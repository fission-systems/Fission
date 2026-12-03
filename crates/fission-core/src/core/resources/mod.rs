//! [`ResourceProvider`] — single entry point for runtime resource paths.
//!
//! Resolution is delegated to [`crate::core::path_config::PathConfig`] (bundle roots, workspace, CWD fallbacks).

use std::borrow::Cow;
use std::path::PathBuf;

use super::path_config::{PATHS, PathConfig};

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
