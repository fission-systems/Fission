//! [`ResourceProvider`] — single entry point for runtime resource paths.
//!
//! Resolution is delegated to [`crate::core::path_config::PathConfig`] (bundle roots, workspace, CWD fallbacks).

use std::borrow::Cow;
use std::path::PathBuf;

use super::path_config::{PATHS, PathConfig};

/// Bundle-relative directory of the embedded function-start patterns.
const EMBEDDED_PATTERNS_DIR: &str = "signatures/patterns";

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
}

/// Every file compiled into the binary, for checks that must cover all of
/// them (digests, layout) rather than look one up.
pub fn embedded_files() -> impl Iterator<Item = ResourceFile> {
    fission_resources::all()
        .iter()
        .map(|&(path, bytes)| ResourceFile::Embedded { path, bytes })
}

impl ResourceFile {
    /// The file's contents. An embedded file is borrowed, not copied.
    pub fn read(&self) -> std::io::Result<Cow<'static, [u8]>> {
        match self {
            Self::File(path) => std::fs::read(path).map(Cow::Owned),
            Self::Embedded { bytes, .. } => Ok(Cow::Borrowed(bytes)),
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
        }
    }

    /// The last path component.
    #[must_use]
    pub fn file_name(&self) -> &str {
        match self {
            Self::File(path) => path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
            Self::Embedded { path, .. } => path.rsplit('/').next().unwrap_or(path),
        }
    }

    /// Where it came from, for diagnostics: a path, or `embedded:<path>`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::File(path) => path.display().to_string(),
            Self::Embedded { path, .. } => format!("embedded:{path}"),
        }
    }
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
