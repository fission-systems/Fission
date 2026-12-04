//! [`ResourceProvider`] — single entry point for runtime resource paths.
//!
//! Resolution is delegated to [`crate::core::path_config::PathConfig`] (bundle roots, workspace, CWD fallbacks).

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::path_config::{PATHS, PathConfig};

/// Bundle-relative directory of the embedded function-start patterns.
const EMBEDDED_PATTERNS_DIR: &str = "signatures/patterns";

/// Bundle-relative directory of the embedded Ghidra data.
pub const EMBEDDED_GHIDRA_DATA_DIR: &str = "ghidra-data";

/// A resource file: one in a bundle on disk, or the copy compiled into the
/// binary ([ADR 0022](https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceFile {
    File(PathBuf),
    Embedded {
        /// Bundle-relative path, e.g. `signatures/ordinals/ordinals.fpk`.
        path: &'static str,
        bytes: &'static [u8],
    },
    /// A file of an override directory, read once and checked against the
    /// digest manifest compiled into the binary. `bytes` are the bytes that
    /// were hashed, so a reader parses exactly what passed the check, not
    /// whatever the path holds by the time it reads.
    Verified {
        path: PathBuf,
        bytes: Arc<[u8]>,
    },
}

/// Every file compiled into the binary, for checks that must cover all of
/// them (digests, layout) rather than look one up.
pub fn embedded_files() -> impl Iterator<Item = ResourceFile> {
    fission_resources::all()
        .iter()
        .map(|&(path, bytes)| ResourceFile::Embedded { path, bytes })
}

/// The licence, notice and disclaimer files compiled into the binary with
/// the third-party data they cover (Ghidra's for `ghidra-data/`, Detect It
/// Easy's for `signatures/die/`), in path order. `fission_cli resources
/// notices` prints them, so a lone binary carries its own attribution.
pub fn embedded_notice_files() -> Vec<ResourceFile> {
    embedded_files()
        .filter(|file| {
            let name = file.file_name().to_ascii_uppercase();
            ["LICENSE", "LICENCE", "NOTICE", "COPYING", "DISCLAIMER"]
                .iter()
                .any(|stem| name.starts_with(stem))
        })
        .collect()
}

impl ResourceFile {
    /// The file's contents. An embedded file is borrowed, not copied.
    pub fn read(&self) -> std::io::Result<Cow<'static, [u8]>> {
        match self {
            Self::File(path) => std::fs::read(path).map(Cow::Owned),
            Self::Embedded { bytes, .. } => Ok(Cow::Borrowed(bytes)),
            Self::Verified { bytes, .. } => Ok(Cow::Owned(bytes.to_vec())),
        }
    }

    pub fn read_to_string(&self) -> std::io::Result<Cow<'static, str>> {
        match self {
            Self::File(path) => std::fs::read_to_string(path).map(Cow::Owned),
            Self::Embedded { path, bytes } => {
                std::str::from_utf8(bytes).map(Cow::Borrowed).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("embedded {path}: {e}"),
                    )
                })
            }
            Self::Verified { path, bytes } => std::str::from_utf8(bytes)
                .map(|text| Cow::Owned(text.to_owned()))
                .map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{}: {e}", path.display()),
                    )
                }),
        }
    }

    /// The last path component.
    #[must_use]
    pub fn file_name(&self) -> &str {
        match self {
            Self::File(path) | Self::Verified { path, .. } => {
                path.file_name().and_then(|n| n.to_str()).unwrap_or("")
            }
            Self::Embedded { path, .. } => path.rsplit('/').next().unwrap_or(path),
        }
    }

    /// Where it came from, for diagnostics: a path, or `embedded:<path>`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::File(path) | Self::Verified { path, .. } => path.display().to_string(),
            Self::Embedded { path, .. } => format!("embedded:{path}"),
        }
    }
}

/// The Ghidra-derived data the loader and analysis read: `.opinion` files
/// (format header to SLEIGH language), the no-return name lists and the
/// DLL `.hints`. A `ghidra-data/` directory from a bundle or
/// `FISSION_GHIDRA_DATA_DIR` when one resolves, otherwise the copy compiled
/// into the binary ([ADR 0022]). The tree is taken whole from one source.
///
/// [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GhidraData {
    Dir(PathBuf),
    Embedded,
}

impl GhidraData {
    /// The directory [`crate::core::resource_roots::find_ghidra_data_dir`]
    /// resolves, else the embedded tree.
    #[must_use]
    pub fn resolve() -> Self {
        crate::core::resource_roots::find_ghidra_data_dir().map_or(Self::Embedded, Self::Dir)
    }

    /// Where the data comes from, for reports: a path, or
    /// `embedded:ghidra-data`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Dir(dir) => dir.display().to_string(),
            Self::Embedded => format!("embedded:{EMBEDDED_GHIDRA_DATA_DIR}"),
        }
    }

    /// Whether the data is usable: [`Self::verify`] passes.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.verify().is_ok()
    }

    /// Check the data against the digest manifest compiled into the binary
    /// and return how many files were checked.
    ///
    /// The embedded copy must match it exactly: the same set of files, each
    /// with the recorded size and SHA-256 ([`verify_embedded_ghidra_data`],
    /// checked once per process). A directory (an explicit override) needs
    /// the `Ghidra/` tree and every file the manifest lists, with the same
    /// size and SHA-256. Files it has beyond those are never read: the
    /// readers below serve a directory's manifest-listed files only. Either
    /// way a truncated, damaged or partial tree is refused instead of quietly
    /// mapping fewer formats.
    pub fn verify(&self) -> Result<usize, String> {
        match self {
            Self::Dir(dir) => verify_ghidra_data_dir(dir),
            Self::Embedded => embedded_ghidra_data_verified(),
        }
    }

    /// The file at `rel` (relative to the `ghidra-data` root, `/`-separated).
    #[must_use]
    pub fn file(&self, rel: &str) -> Option<ResourceFile> {
        match self {
            Self::Dir(dir) => {
                let entries = ghidra_data_dir_entries(dir).ok()?;
                let entry = entries.iter().find(|entry| entry.path == rel)?;
                read_verified(dir, entry)
                    .inspect_err(|e| tracing::error!("Ghidra data: {e}"))
                    .ok()
            }
            Self::Embedded => {
                fission_resources::entry(&format!("{EMBEDDED_GHIDRA_DATA_DIR}/{rel}"))
                    .map(|(path, bytes)| ResourceFile::Embedded { path, bytes })
            }
        }
    }

    /// Every file named `*.<extension>` anywhere in the tree, sorted by path.
    /// Hidden files and AppleDouble (`._*`) companions are skipped.
    #[must_use]
    pub fn files_with_extension(&self, extension: &str) -> Vec<ResourceFile> {
        self.files_where(|rel| {
            rel.rsplit_once('.')
                .is_some_and(|(_, ext)| ext == extension)
        })
    }

    /// The files directly inside `rel_dir`, sorted by path.
    #[must_use]
    pub fn files_in(&self, rel_dir: &str) -> Vec<ResourceFile> {
        let prefix = format!("{}/", rel_dir.trim_end_matches('/'));
        self.files_where(|rel| {
            rel.strip_prefix(&prefix)
                .is_some_and(|name| !name.contains('/'))
        })
    }

    /// Files whose `/`-separated path relative to the root satisfies `keep`.
    fn files_where(&self, keep: impl Fn(&str) -> bool) -> Vec<ResourceFile> {
        fn visible(rel: &str) -> bool {
            !rel.rsplit('/').next().unwrap_or(rel).starts_with('.')
        }
        match self {
            // Only what the embedded manifest lists, each file read once and
            // checked: an unlisted `.opinion` or `.hints` dropped into an
            // override directory is never parsed, and the bytes handed out
            // are the bytes that were hashed. One failed file empties the
            // whole set rather than mapping fewer formats.
            Self::Dir(dir) => {
                let Ok(mut entries) = ghidra_data_dir_entries(dir) else {
                    return Vec::new();
                };
                entries.retain(|entry| visible(&entry.path) && keep(&entry.path));
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                entries
                    .iter()
                    .map(|entry| read_verified(dir, entry))
                    .collect::<Result<Vec<_>, _>>()
                    .inspect_err(|e| tracing::error!("Ghidra data: {e}"))
                    .unwrap_or_default()
            }
            Self::Embedded => {
                let skip = EMBEDDED_GHIDRA_DATA_DIR.len() + 1;
                fission_resources::files_under(EMBEDDED_GHIDRA_DATA_DIR)
                    .filter(|(path, _)| visible(&path[skip..]) && keep(&path[skip..]))
                    .map(|(path, bytes)| ResourceFile::Embedded { path, bytes })
                    .collect()
            }
        }
    }
}

/// [`verify_embedded_ghidra_data`], run once per process. A failure is
/// logged once and makes the embedded copy count as missing.
pub fn embedded_ghidra_data_verified() -> Result<usize, String> {
    static VERIFIED: std::sync::OnceLock<Result<usize, String>> = std::sync::OnceLock::new();
    VERIFIED
        .get_or_init(|| {
            verify_embedded_ghidra_data().inspect_err(|e| {
                tracing::error!("the embedded Ghidra data failed its digest check: {e}");
            })
        })
        .clone()
}

/// The embedded Ghidra data's digest manifest, relative to the bundle root.
const GHIDRA_DATA_MANIFEST: &str = "ghidra-data/MANIFEST.sha256.json";

/// Check every embedded Ghidra data file against the SHA-256 and size its
/// manifest records, and that the manifest lists every embedded file. This is
/// the in-binary form of #1674: a truncated or swapped file would otherwise
/// parse into fewer opinions or no-return names without any error. Returns
/// the number of files checked.
pub fn verify_embedded_ghidra_data() -> Result<usize, String> {
    verify_embedded_ghidra_data_in(fission_resources::files_under(EMBEDDED_GHIDRA_DATA_DIR))
}

/// [`verify_embedded_ghidra_data`] over a given `(path, bytes)` table, the
/// shape `fission_resources` embeds: its `ghidra-data/MANIFEST.sha256.json`
/// against every other `ghidra-data/` entry.
fn verify_embedded_ghidra_data_in<'a>(
    table: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize, String> {
    let mut manifest = None;
    let mut embedded = Vec::new();
    for (path, bytes) in table {
        if path == GHIDRA_DATA_MANIFEST {
            manifest = Some(bytes);
        } else if path.starts_with(EMBEDDED_GHIDRA_DATA_DIR)
            && path.as_bytes().get(EMBEDDED_GHIDRA_DATA_DIR.len()) == Some(&b'/')
        {
            embedded.push((path, bytes));
        }
    }
    let manifest = manifest.ok_or_else(|| format!("embedded {GHIDRA_DATA_MANIFEST} is missing"))?;
    verify_digest_manifest(manifest, EMBEDDED_GHIDRA_DATA_DIR, &embedded)
}

/// Write the embedded Ghidra data into `dir` as an on-disk tree (tests).
#[cfg(test)]
pub(crate) fn write_embedded_ghidra_data(dir: &Path) {
    let skip = EMBEDDED_GHIDRA_DATA_DIR.len() + 1;
    for (path, bytes) in fission_resources::files_under(EMBEDDED_GHIDRA_DATA_DIR) {
        let out = dir.join(&path[skip..]);
        std::fs::create_dir_all(out.parent().expect("a file has a parent")).unwrap();
        std::fs::write(out, bytes).unwrap();
    }
}

/// A Ghidra data directory against the embedded digest manifest: the
/// `Ghidra/` tree, and every listed file present with the recorded size and
/// SHA-256. Extra files are allowed, and never read.
fn verify_ghidra_data_dir(dir: &Path) -> Result<usize, String> {
    let entries = ghidra_data_dir_entries(dir)?;
    for entry in &entries {
        read_verified(dir, entry)?;
    }
    Ok(entries.len())
}

/// The files a Ghidra data directory is read for: the embedded manifest's
/// entries, provided `dir` has the `Ghidra/` tree.
fn ghidra_data_dir_entries(dir: &Path) -> Result<Vec<DigestEntry>, String> {
    if !crate::core::resource_fs::is_dir(dir.join("Ghidra")) {
        return Err(format!("{} has no Ghidra/ tree", dir.display()));
    }
    let manifest = fission_resources::get(GHIDRA_DATA_MANIFEST)
        .ok_or_else(|| format!("embedded {GHIDRA_DATA_MANIFEST} is missing"))?;
    parse_digest_manifest(manifest, EMBEDDED_GHIDRA_DATA_DIR)
}

/// `entry` read from `dir` once and checked against its size and digest.
fn read_verified(dir: &Path, entry: &DigestEntry) -> Result<ResourceFile, String> {
    let path = dir.join(&entry.path);
    // Through the resource seam, so a host that mounts the tree in memory
    // (WebAssembly) is checked the same way.
    let bytes =
        crate::core::resource_fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    check_digest_entry(&path.display().to_string(), &bytes, entry)?;
    Ok(ResourceFile::Verified {
        path,
        bytes: bytes.into(),
    })
}

#[derive(serde::Deserialize)]
struct DigestEntry {
    path: String,
    sha256: String,
    size: usize,
}

fn parse_digest_manifest(manifest: &[u8], dir: &str) -> Result<Vec<DigestEntry>, String> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        files: Vec<DigestEntry>,
    }
    serde_json::from_slice::<Manifest>(manifest)
        .map(|m| m.files)
        .map_err(|e| format!("{dir} manifest: {e}"))
}

/// `bytes` (reported as `name`) against one manifest entry.
fn check_digest_entry(name: &str, bytes: &[u8], entry: &DigestEntry) -> Result<(), String> {
    if bytes.len() != entry.size {
        return Err(format!(
            "{name}: {} bytes, manifest records {}",
            bytes.len(),
            entry.size
        ));
    }
    let digest: String = fission_util::sha256::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !digest.eq_ignore_ascii_case(&entry.sha256) {
        return Err(format!(
            "{name}: sha256 {digest}, manifest records {}",
            entry.sha256
        ));
    }
    Ok(())
}

/// `manifest` (`{"files": [{"path", "sha256", "size"}]}`, paths relative to
/// `dir`) against `files` (`(dir/path, bytes)`): the same set of paths, and
/// each file's size and digest as recorded.
fn verify_digest_manifest(
    manifest: &[u8],
    dir: &str,
    files: &[(&str, &[u8])],
) -> Result<usize, String> {
    let mut listed = std::collections::BTreeSet::new();
    for entry in &parse_digest_manifest(manifest, dir)? {
        let path = format!("{dir}/{}", entry.path);
        let Some((_, bytes)) = files.iter().find(|(name, _)| *name == path) else {
            return Err(format!("{path} is in the manifest but not embedded"));
        };
        check_digest_entry(&path, bytes, entry)?;
        listed.insert(path);
    }
    if let Some((extra, _)) = files.iter().find(|(name, _)| !listed.contains(*name)) {
        return Err(format!("{extra} is embedded but not in the manifest"));
    }
    Ok(listed.len())
}

/// Process-global resource paths (FID, DIE, patterns, Win32 typeinfo).
#[derive(Clone, Debug)]
pub struct ResourceProvider {
    paths: PathConfig,
}

impl ResourceProvider {
    /// Snapshot from the lazily initialized global [`PATHS`].
    #[must_use]
    pub fn global() -> Self {
        Self {
            paths: PATHS.clone(),
        }
    }

    /// Fresh detection (use for diagnostics; prefer [`Self::global`] for steady-state runtime).
    #[must_use]
    pub fn detect() -> Self {
        Self {
            paths: PathConfig::detect(),
        }
    }

    #[must_use]
    pub fn from_paths(paths: PathConfig) -> Self {
        Self { paths }
    }

    #[must_use]
    pub fn paths(&self) -> &PathConfig {
        &self.paths
    }

    #[must_use]
    pub fn into_paths(self) -> PathConfig {
        self.paths
    }

    /// `signatures/<rel>` from the resolved bundle when the bundle has that
    /// file, otherwise the copy compiled into the binary.
    #[must_use]
    pub fn signature_file(&self, rel: &str) -> Option<ResourceFile> {
        if let Some(base) = &self.paths.signatures_base {
            let path = base.join(rel);
            if path.is_file() {
                return Some(ResourceFile::File(path));
            }
        }
        fission_resources::entry(&format!("signatures/{rel}"))
            .map(|(path, bytes)| ResourceFile::Embedded { path, bytes })
    }

    /// The files in `signatures/<rel_dir>`, sorted by name: the bundle's
    /// directory when the bundle has one, otherwise the embedded copy. A
    /// directory is taken whole from one source, so two versions of a
    /// table set never mix.
    #[must_use]
    pub fn signature_files_under(&self, rel_dir: &str) -> Vec<ResourceFile> {
        if let Some(base) = &self.paths.signatures_base {
            let dir = base.join(rel_dir);
            if dir.is_dir() {
                let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
                    .map(|entries| {
                        entries
                            .flatten()
                            .map(|entry| entry.path())
                            .filter(|path| path.is_file())
                            .collect()
                    })
                    .unwrap_or_default();
                files.sort();
                return files.into_iter().map(ResourceFile::File).collect();
            }
        }
        let dir = format!("signatures/{rel_dir}");
        fission_resources::files_under(&dir)
            .filter(|(path, _)| !path[dir.len() + 1..].contains('/'))
            .map(|(path, bytes)| ResourceFile::Embedded { path, bytes })
            .collect()
    }

    /// A configured path when one resolves (it honours overrides such as
    /// `[paths] gdt_dir`), otherwise `signatures/<embedded_rel>` from
    /// [`Self::signature_file`].
    fn path_or_signature_file(
        &self,
        found: Option<PathBuf>,
        embedded_rel: &str,
    ) -> Option<ResourceFile> {
        found
            .filter(|path| path.is_file())
            .map(ResourceFile::File)
            .or_else(|| self.signature_file(embedded_rel))
    }

    /// `typeinfo/win32/<filename>`.
    #[must_use]
    pub fn win32_typeinfo_file(&self, filename: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(
            self.paths.get_win32_typeinfo_json_path(filename),
            &format!("typeinfo/win32/{filename}"),
        )
    }

    /// `typeinfo/generic/<filename>`.
    #[must_use]
    pub fn generic_typeinfo_file(&self, filename: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(
            self.paths.get_generic_typeinfo_json_path(filename),
            &format!("typeinfo/generic/{filename}"),
        )
    }

    /// `typeinfo/mac_10.9/<filename>`.
    #[must_use]
    pub fn mac_typeinfo_file(&self, filename: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(
            self.paths.get_mac_typeinfo_json_path(filename),
            &format!("typeinfo/mac_10.9/{filename}"),
        )
    }

    /// `typeinfo/rust/<filename>` (not bundled today; a bundle may add it).
    #[must_use]
    pub fn rust_typeinfo_file(&self, filename: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(
            self.paths.get_rust_typeinfo_json_path(filename),
            &format!("typeinfo/rust/{filename}"),
        )
    }

    /// `patterns/<rel>`: function-start patterns (`ghidra/*.xml`) and the
    /// MSVC CRT table. A bundle's copy wins, then the one compiled in; there
    /// is no working-directory search ([ADR 0022] §6).
    ///
    /// [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md
    #[must_use]
    pub fn pattern_file(&self, rel: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(self.paths.get_pattern_file(rel), &format!("patterns/{rel}"))
    }

    /// Where the patterns come from, for reports: the bundle's `patterns/`
    /// directory, else `embedded:signatures/patterns` when the binary carries
    /// them.
    #[must_use]
    pub fn patterns_source(&self) -> Option<String> {
        self.paths
            .patterns_dir
            .as_ref()
            .filter(|dir| dir.is_dir())
            .map(|dir| dir.display().to_string())
            .or_else(|| {
                fission_resources::files_under(EMBEDDED_PATTERNS_DIR)
                    .next()
                    .map(|_| format!("embedded:{EMBEDDED_PATTERNS_DIR}"))
            })
    }

    /// The `*.json` pattern tables directly in `patterns/`, from the same
    /// source as [`Self::patterns_source`].
    #[must_use]
    pub fn pattern_json_files(&self) -> Vec<ResourceFile> {
        self.signature_files_under("patterns")
            .into_iter()
            .filter(|file| file.file_name().ends_with(".json"))
            .collect()
    }

    /// `ordinals/<filename>`.
    #[must_use]
    pub fn ordinals_file(&self, filename: &str) -> Option<ResourceFile> {
        self.path_or_signature_file(
            self.paths.get_ordinals_json_path(filename),
            &format!("ordinals/{filename}"),
        )
    }

    #[must_use]
    pub fn die_pe_signatures_json(&self) -> Option<PathBuf> {
        self.paths.get_die_signatures_path()
    }

    #[must_use]
    pub fn die_mirror_root(&self) -> Option<PathBuf> {
        self.paths.die_mirror_root()
    }

    #[must_use]
    pub fn win_api_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_win_api_signatures_path()
    }

    #[must_use]
    pub fn ntoskrnl_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_ntoskrnl_signatures_path()
    }

    #[must_use]
    pub fn generic_clib_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_generic_clib_signatures_path()
    }

    #[must_use]
    pub fn generic_clib_64_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_generic_clib_64_signatures_path()
    }

    #[must_use]
    pub fn mac_osx_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_mac_osx_signatures_path()
    }

    #[must_use]
    pub fn win32_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.paths.get_win32_typeinfo_json_path(filename)
    }

    #[must_use]
    pub fn wdk_signatures_txt(&self) -> Option<PathBuf> {
        self.paths.get_wdk_signatures_path()
    }

    #[must_use]
    pub fn rust_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.paths.get_rust_typeinfo_json_path(filename)
    }

    #[must_use]
    pub fn generic_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.paths.get_generic_typeinfo_json_path(filename)
    }

    #[must_use]
    pub fn mac_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.paths.get_mac_typeinfo_json_path(filename)
    }

    #[must_use]
    pub fn ordinals_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.paths.get_ordinals_json_path(filename)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A configuration that found no bundle anywhere: what a lone binary sees.
    fn no_bundle() -> PathConfig {
        PathConfig {
            utils_root: None,
            signatures_base: None,
            fid_dir: None,
            fidb_java_dir: None,
            gdt_dir: None,
            die_dir: None,
            patterns_dir: None,
            workspace_root: None,
        }
    }

    fn embedded_path(file: Option<ResourceFile>) -> Option<&'static str> {
        match file {
            Some(ResourceFile::Embedded { path, .. }) => Some(path),
            _ => None,
        }
    }

    #[test]
    fn the_embedded_notices_cover_every_third_party_tree() {
        let paths: Vec<_> = embedded_notice_files()
            .iter()
            .map(ResourceFile::describe)
            .collect();
        // The exact set: a new compiled-in file that matches the name rule
        // (for instance one deep inside ghidra-data/Ghidra/) must be looked
        // at before `resources notices` starts printing it.
        assert_eq!(
            paths,
            [
                "embedded:ghidra-data/DISCLAIMER.md",
                "embedded:ghidra-data/LICENSE",
                "embedded:ghidra-data/NOTICE",
                "embedded:licenses/angr/LICENSE",
                "embedded:licenses/phnt/LICENSE",
                "embedded:licenses/retdec/LICENSE",
                "embedded:licenses/win32metadata/LICENSE",
                "embedded:signatures/die/detect-it-easy/LICENSE",
            ]
        );
        for file in embedded_notice_files() {
            assert!(
                !file.read_to_string().unwrap().trim().is_empty(),
                "{file:?}"
            );
        }
    }

    /// Each upstream licence text compiled in under `licenses/` is the one
    /// for the holder `NOTICE` credits: a text swapped between directories,
    /// or a refresh that changed the holder, fails here.
    #[test]
    fn each_compiled_in_licence_names_the_holder_notice_credits() {
        for (dir, holder, licence) in [
            ("retdec", "Copyright (c) 2017 Avast Software", "MIT License"),
            (
                "angr",
                "Copyright (c) 2015, The Regents of the University of California",
                "Redistributions in binary form must reproduce",
            ),
            (
                "phnt",
                "Copyright (c) 2022 Winsider Seminars & Solutions, Inc.",
                "MIT License",
            ),
            (
                "win32metadata",
                "Copyright (c) Microsoft Corporation",
                "MIT License",
            ),
        ] {
            let path = format!("licenses/{dir}/LICENSE");
            let text = std::str::from_utf8(
                fission_resources::get(&path).unwrap_or_else(|| panic!("{path} is not embedded")),
            )
            .unwrap();
            assert!(text.contains(holder), "{path} does not name {holder:?}");
            assert!(text.contains(licence), "{path} is not the {licence:?} text");
        }
    }

    #[test]
    fn every_embedded_ghidra_data_file_matches_its_manifest() {
        let checked = verify_embedded_ghidra_data().unwrap();
        // 31 opinion files, 6 no-return files, 4 hints, 3 licence files.
        assert!(checked >= 40, "only {checked} files checked");
    }

    #[test]
    fn a_changed_missing_or_unlisted_file_fails_the_digest_check() {
        let manifest = br#"{"files":[{"path":"a.txt","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}]}"#;
        assert_eq!(
            verify_digest_manifest(manifest, "d", &[("d/a.txt", b"hello")]),
            Ok(1)
        );
        let flipped = verify_digest_manifest(manifest, "d", &[("d/a.txt", b"hellp")]);
        assert!(flipped.unwrap_err().contains("sha256"));
        let short = verify_digest_manifest(manifest, "d", &[("d/a.txt", b"hell")]);
        assert!(short.unwrap_err().contains("bytes"));
        let missing = verify_digest_manifest(manifest, "d", &[]);
        assert!(missing.unwrap_err().contains("not embedded"));
        let extra =
            verify_digest_manifest(manifest, "d", &[("d/a.txt", b"hello"), ("d/b.txt", b"x")]);
        assert!(extra.unwrap_err().contains("not in the manifest"));
    }

    /// The table check behind [`embedded_ghidra_data_verified`]: the real
    /// table passes; the same table with one byte of one file flipped, or
    /// one file left out, fails and names the file.
    #[test]
    fn a_damaged_embedded_table_fails_the_digest_check() {
        let table: Vec<(&str, &[u8])> = fission_resources::all().to_vec();
        let checked =
            verify_embedded_ghidra_data_in(table.iter().copied()).expect("the real table passes");
        assert!(checked >= 40, "{checked} files checked");

        let target = "ghidra-data/Ghidra/Processors/x86/data/languages/x86.opinion";
        let mut flipped = fission_resources::get(target)
            .expect("x86.opinion")
            .to_vec();
        flipped[0] ^= 1;
        let damaged = table
            .iter()
            .map(|&(path, bytes)| (path, if path == target { &flipped[..] } else { bytes }));
        let err = verify_embedded_ghidra_data_in(damaged).unwrap_err();
        assert!(
            err.contains("x86.opinion") && err.contains("sha256"),
            "{err}"
        );

        let without = table.iter().copied().filter(|(path, _)| *path != target);
        let err = verify_embedded_ghidra_data_in(without).unwrap_err();
        assert!(
            err.contains("x86.opinion") && err.contains("not embedded"),
            "{err}"
        );

        let no_manifest = table
            .iter()
            .copied()
            .filter(|(path, _)| *path != GHIDRA_DATA_MANIFEST);
        assert!(verify_embedded_ghidra_data_in(no_manifest).is_err());
    }

    /// An override directory is held to the embedded manifest: a faithful
    /// copy (with extra files) passes; a changed, missing or `Ghidra/`-less
    /// tree does not.
    #[test]
    fn a_ghidra_data_directory_is_checked_against_the_embedded_manifest() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        write_embedded_ghidra_data(dir.path());
        fs::write(dir.path().join("Ghidra").join("extra.txt"), b"not read").unwrap();
        let data = GhidraData::Dir(dir.path().to_path_buf());
        assert_eq!(data.verify(), verify_embedded_ghidra_data());
        assert!(data.is_complete());

        let opinion = dir
            .path()
            .join("Ghidra/Processors/x86/data/languages/x86.opinion");
        let original = fs::read(&opinion).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        fs::write(&opinion, &changed).unwrap();
        let err = data.verify().unwrap_err();
        assert!(
            err.contains("x86.opinion") && err.contains("sha256"),
            "{err}"
        );
        assert!(!data.is_complete());

        fs::remove_file(&opinion).unwrap();
        assert!(data.verify().unwrap_err().contains("x86.opinion"));
        fs::write(&opinion, &original).unwrap();
        assert!(data.is_complete());

        let empty = fission_util::tempdir::tempdir().unwrap();
        let err = GhidraData::Dir(empty.path().to_path_buf())
            .verify()
            .unwrap_err();
        assert!(err.contains("no Ghidra/ tree"), "{err}");
    }

    #[test]
    fn the_embedded_ghidra_data_has_what_the_readers_look_for() {
        let data = GhidraData::Embedded;
        assert!(data.is_complete());
        assert_eq!(data.describe(), "embedded:ghidra-data");
        let opinions = data.files_with_extension("opinion");
        assert!(opinions.len() >= 30, "{} opinion files", opinions.len());
        assert!(
            opinions.iter().any(|f| f.describe()
                == "embedded:ghidra-data/Ghidra/Processors/x86/data/languages/x86.opinion"),
            "{opinions:?}"
        );
        let hints = data.files_in("Ghidra/Features/Base/data/symbols/win64");
        let names: Vec<_> = hints.iter().map(ResourceFile::file_name).collect();
        assert_eq!(names, ["kernel32.hints", "msvcrt.hints"]);
        assert!(
            data.file("Ghidra/Features/Base/data/noReturnFunctionConstraints.xml")
                .is_some()
        );
        // Third-party notices travel with the data they cover.
        for notice in ["LICENSE", "NOTICE", "DISCLAIMER.md"] {
            assert!(data.file(notice).is_some(), "{notice}");
        }
    }

    /// While the checkout still carries `utils/ghidra-data`, the embedded
    /// copy must not drift from it. The tree is found from this crate's own
    /// manifest directory, so the test never passes by not finding it.
    #[test]
    fn the_embedded_ghidra_data_matches_the_checked_in_tree() {
        let utils = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the crate sits two levels below the checkout")
            .join("utils")
            .join("ghidra-data");
        assert!(
            utils.is_dir(),
            "{} is gone: remove this drift guard with it (ADR 0022 step 5)",
            utils.display()
        );
        let on_disk_root = utils.clone();
        let on_disk = GhidraData::Dir(utils);
        for file in GhidraData::Embedded.files_where(|rel| rel != "MANIFEST.sha256.json") {
            let ResourceFile::Embedded { path, bytes } = file else {
                unreachable!()
            };
            let rel = &path[EMBEDDED_GHIDRA_DATA_DIR.len() + 1..];
            let disk = on_disk
                .file(rel)
                .unwrap_or_else(|| panic!("{rel} not in utils/ghidra-data"));
            assert_eq!(disk.read().unwrap().as_ref(), bytes, "{rel}");
        }
        // Every opinion file the disk tree has is embedded too. Walked
        // directly: a directory's readers only see what the manifest lists.
        let mut opinions = 0;
        let mut stack = vec![on_disk_root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "opinion") {
                    opinions += 1;
                }
            }
        }
        assert_eq!(
            opinions,
            GhidraData::Embedded.files_with_extension("opinion").len()
        );
    }

    /// An override directory is read for the files the embedded manifest
    /// lists and nothing else: an extra `.opinion` or `.hints` beside a
    /// valid tree is never handed to a parser, and a listed file is served
    /// as the bytes that passed the digest check.
    #[test]
    fn an_override_directory_serves_only_its_verified_manifest_files() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        write_embedded_ghidra_data(dir.path());
        let languages = dir.path().join("Ghidra/Processors/x86/data/languages");
        fs::write(languages.join("planted.opinion"), b"<opinions/>").unwrap();
        let win64 = dir.path().join("Ghidra/Features/Base/data/symbols/win64");
        fs::write(win64.join("planted.hints"), b"<hints/>").unwrap();
        let data = GhidraData::Dir(dir.path().to_path_buf());
        assert!(data.is_complete(), "extra files do not fail the check");

        let opinions = data.files_with_extension("opinion");
        let embedded = GhidraData::Embedded.files_with_extension("opinion");
        assert_eq!(opinions.len(), embedded.len());
        assert!(
            opinions.iter().all(|f| f.file_name() != "planted.opinion"),
            "{opinions:?}"
        );
        let names: Vec<_> = data
            .files_in("Ghidra/Features/Base/data/symbols/win64")
            .iter()
            .map(|f| f.file_name().to_owned())
            .collect();
        assert_eq!(names, ["kernel32.hints", "msvcrt.hints"]);
        assert_eq!(
            data.file("Ghidra/Processors/x86/data/languages/planted.opinion"),
            None
        );

        // The served bytes are the checked ones: changing the file after it
        // was read does not change what the reader parses.
        let x86 = data
            .file("Ghidra/Processors/x86/data/languages/x86.opinion")
            .expect("listed");
        assert!(matches!(x86, ResourceFile::Verified { .. }), "{x86:?}");
        let checked = x86.read().unwrap().into_owned();
        fs::write(languages.join("x86.opinion"), b"<opinions/>").unwrap();
        assert_eq!(x86.read().unwrap().as_ref(), checked.as_slice());
        // A damaged listed file is not served at all.
        assert_eq!(
            data.file("Ghidra/Processors/x86/data/languages/x86.opinion"),
            None
        );
        assert!(data.files_with_extension("opinion").is_empty());
    }

    #[test]
    fn with_no_bundle_the_patterns_come_from_the_binary() {
        let provider = ResourceProvider::from_paths(no_bundle());
        assert_eq!(
            embedded_path(provider.pattern_file("ghidra/ARM_LE_patterns.xml")),
            Some("signatures/patterns/ghidra/ARM_LE_patterns.xml")
        );
        assert_eq!(
            embedded_path(provider.pattern_file("msvc_x64_crt.json")),
            Some("signatures/patterns/msvc_x64_crt.json")
        );
        assert_eq!(provider.pattern_file("ghidra/nope.xml"), None);
        assert_eq!(
            provider.patterns_source().as_deref(),
            Some("embedded:signatures/patterns")
        );
        let tables: Vec<_> = provider
            .pattern_json_files()
            .iter()
            .map(|f| f.file_name().to_owned())
            .collect();
        assert_eq!(tables, ["msvc_x64_crt.json"]);
        // Every embedded pattern file is text the parsers can read in place.
        let xml = provider
            .pattern_file("ghidra/x86-64gcc_patterns.xml")
            .unwrap()
            .read_to_string()
            .unwrap();
        assert!(
            xml.contains("<patternlist>"),
            "{}",
            &xml[..xml.len().min(200)]
        );
    }

    #[test]
    fn a_bundle_pattern_file_wins_over_the_embedded_one() {
        let bundle = fission_util::tempdir::tempdir().unwrap();
        let sig = bundle.path().join("signatures");
        let ghidra = sig.join("patterns/ghidra");
        fs::create_dir_all(&ghidra).unwrap();
        fs::write(ghidra.join("ARM_LE_patterns.xml"), b"<patternlist/>").unwrap();
        let paths = PathConfig {
            signatures_base: Some(sig.clone()),
            patterns_dir: Some(sig.join("patterns")),
            ..no_bundle()
        };
        let provider = ResourceProvider::from_paths(paths);

        assert_eq!(
            provider.pattern_file("ghidra/ARM_LE_patterns.xml"),
            Some(ResourceFile::File(ghidra.join("ARM_LE_patterns.xml")))
        );
        // A file the bundle lacks still comes from the binary.
        assert_eq!(
            embedded_path(provider.pattern_file("ghidra/x86gcc_patterns.xml")),
            Some("signatures/patterns/ghidra/x86gcc_patterns.xml")
        );
        assert_eq!(
            provider.patterns_source(),
            Some(sig.join("patterns").display().to_string())
        );
    }
}
