//! Path Configuration for Fission Resources
//!
//! Centralized path resolution for all signature files, type databases,
//! and other resources. Mirrors C++ fission::config::PathConfig.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Global path configuration instance
pub static PATHS: LazyLock<PathConfig> = LazyLock::new(PathConfig::detect);

/// Search directories for DIE signatures
const DIE_SEARCH_DIRS: &[&str] = &[
    "./signatures/die/",
    "../signatures/die/",
    "../../signatures/die/",
    "./utils/signatures/die/",
    "../utils/signatures/die/",
    "../../utils/signatures/die/",
];

/// Search directories for GDT files
const GDT_SEARCH_PREFIXES: &[&str] = &[
    "../../signatures/typeinfo/win32/",
    "../signatures/typeinfo/win32/",
    "./signatures/typeinfo/win32/",
    "signatures/typeinfo/win32/",
    "../../utils/signatures/typeinfo/win32/",
    "../utils/signatures/typeinfo/win32/",
    "./utils/signatures/typeinfo/win32/",
    "utils/signatures/typeinfo/win32/",
];

/// Where the search lists above start from: the working directory and its
/// two parents.
const LEGACY_SEARCH_ROOTS: &[&str] = &[".", "..", "../.."];

fn collect_function_fpks(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_function_fpks(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("fpk") {
            out.push(path);
        }
    }
}

/// Path configuration for Fission resources
#[derive(Debug, Clone)]
pub struct PathConfig {
    /// The `utils/` directory itself, from which every resource kind resolves
    /// through `resource_layout`. Present for both the split and legacy trees.
    pub utils_root: Option<PathBuf>,
    /// Base directory for signatures
    pub signatures_base: Option<PathBuf>,
    /// Native FunctionDB directory (`databases/functions/.../*.fpk`)
    pub functions_dir: Option<PathBuf>,
    /// Native TypeDB directory (`databases/types/.../*.fpk`)
    pub types_dir: Option<PathBuf>,
    /// GDT (type info) directory
    pub gdt_dir: Option<PathBuf>,
    /// DIE signatures directory
    pub die_dir: Option<PathBuf>,
    /// Pattern signatures directory
    pub patterns_dir: Option<PathBuf>,
    /// Workspace root (detected or from env)
    pub workspace_root: Option<PathBuf>,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self::detect()
    }
}

pub(super) fn legacy_workspace_signatures_dir(workspace_root: &Path) -> PathBuf {
    workspace_root.join("utils").join("signatures")
}

fn workspace_signatures_base(workspace_root: &PathBuf) -> Option<PathBuf> {
    let direct = workspace_root.join("signatures");
    if direct.exists() {
        return Some(direct);
    }

    let legacy = legacy_workspace_signatures_dir(workspace_root);
    if legacy.exists() {
        return Some(legacy);
    }

    None
}

fn workspace_gdt_dir(workspace_root: &PathBuf) -> Option<PathBuf> {
    let direct = workspace_root
        .join("signatures")
        .join("typeinfo")
        .join("win32");
    if direct.exists() {
        return Some(direct);
    }

    let legacy = workspace_root
        .join("utils")
        .join("signatures")
        .join("typeinfo")
        .join("win32");
    if legacy.exists() {
        return Some(legacy);
    }

    None
}

fn workspace_die_mirror(workspace_root: &PathBuf) -> Option<PathBuf> {
    let direct = workspace_root
        .join("signatures")
        .join("die")
        .join("detect-it-easy");
    if direct.is_dir() {
        return Some(direct);
    }
    let legacy = workspace_root
        .join("utils")
        .join("signatures")
        .join("die")
        .join("detect-it-easy");
    legacy.is_dir().then_some(legacy)
}

/// A relative search directory, only when no bundle resolved.
fn legacy_dir(legacy: bool, candidates: &[&str]) -> Option<PathBuf> {
    legacy
        .then(|| crate::core::utils::find_existing_dir(candidates))
        .flatten()
}

impl PathConfig {
    /// Whether the working-directory-relative search lists apply: only for a
    /// configuration that found no signature bundle anywhere.
    fn uses_legacy_search(&self) -> bool {
        self.signatures_base.is_none()
    }

    /// Every directory a resource lookup of this configuration may read
    /// from disk, whether or not it exists now: the directories resolved at
    /// detection, the trees a lookup falls back to under the workspace root,
    /// and the trees the working-directory search lists reach into.
    ///
    /// For a caller that has to notice a resource appearing, changing or
    /// going away: the analysis cache keys its answers by a listing of these.
    #[must_use]
    pub fn probed_resource_dirs(&self) -> Vec<PathBuf> {
        // Every field is named: one added later does not compile until it is
        // listed here or shown to name no directory.
        let Self {
            utils_root,
            signatures_base,
            functions_dir,
            types_dir,
            gdt_dir,
            die_dir,
            patterns_dir,
            workspace_root,
        } = self;
        let mut dirs: Vec<PathBuf> = [
            utils_root,
            signatures_base,
            functions_dir,
            types_dir,
            gdt_dir,
            die_dir,
            patterns_dir,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
        if let Some(workspace) = workspace_root {
            for kind in ["utils", "signatures", "databases"] {
                dirs.push(workspace.join(kind));
            }
        }
        for from in LEGACY_SEARCH_ROOTS {
            dirs.push(Path::new(from).join("signatures"));
            dirs.push(legacy_workspace_signatures_dir(Path::new(from)));
        }
        dirs
    }

    /// Detect paths based on current working directory and environment
    pub fn detect() -> Self {
        let workspace_root = crate::core::utils::find_workspace_root("FISSION_ROOT");
        let explicit_roots = crate::core::resource_roots::explicit_bundle_roots();
        let ambient_roots = crate::core::resource_roots::ambient_bundle_roots();

        let signatures_base = crate::core::resource_roots::resolve_signatures_base_from_roots(
            explicit_roots.iter().cloned(),
        )
        .or_else(|| workspace_root.as_ref().and_then(workspace_signatures_base))
        .or_else(|| {
            crate::core::resource_roots::resolve_signatures_base_from_roots(
                ambient_roots.iter().cloned(),
            )
        });

        // `utils/` itself, for resolving the packer sources under `source/`.
        let utils_root = signatures_base
            .as_ref()
            .and_then(|base| base.parent().map(Path::to_path_buf))
            .or_else(|| workspace_root.as_ref().map(|root| root.join("utils")));

        // The relative search lists are for a tree with no bundle at all. Once a
        // bundle resolved, a kind it lacks is absent: falling back to
        // `./utils/signatures/die/` and friends made the answer depend on the
        // working directory, mixed two bundles under one `--resource-root`, and
        // let files beside an analysed sample stand in for the bundle's.
        let legacy = signatures_base.is_none();
        let functions_dir = crate::core::resource_roots::resolve_functions_dir_from_roots(
            explicit_roots.iter().cloned(),
        )
        .or_else(|| {
            workspace_root
                .as_ref()
                .map(|root| root.join("databases").join("functions"))
                .filter(|path| path.is_dir())
        })
        .or_else(|| {
            crate::core::resource_roots::resolve_functions_dir_from_roots(
                ambient_roots.iter().cloned(),
            )
        })
        .or_else(|| {
            signatures_base
                .as_ref()
                .map(|base| base.join("functions"))
                .filter(|path| path.is_dir())
        });
        let types_dir = crate::core::resource_roots::resolve_types_dir_from_roots(explicit_roots)
            .or_else(|| {
                workspace_root
                    .as_ref()
                    .map(|root| root.join("databases").join("types"))
                    .filter(|path| path.is_dir())
            })
            .or_else(|| crate::core::resource_roots::resolve_types_dir_from_roots(ambient_roots))
            .or_else(|| {
                signatures_base
                    .as_ref()
                    .map(|base| base.join("types"))
                    .filter(|path| path.is_dir())
            });

        let gdt_dir = signatures_base
            .as_ref()
            .map(|base| base.join("typeinfo").join("win32"))
            .filter(|p| p.exists())
            .or_else(|| {
                legacy
                    .then(|| workspace_root.as_ref().and_then(workspace_gdt_dir))
                    .flatten()
            })
            .or_else(|| legacy_dir(legacy, GDT_SEARCH_PREFIXES));

        let die_dir = signatures_base
            .as_ref()
            .map(|base| base.join("die"))
            .filter(|p| p.exists())
            .or_else(|| legacy_dir(legacy, DIE_SEARCH_DIRS));

        // Patterns are compiled into the binary (ADR 0022): a bundle's copy
        // overrides them, and there is no working-directory search to fall
        // back to (`ResourceProvider::pattern_file`).
        let patterns_dir = signatures_base
            .as_ref()
            .map(|base| base.join("patterns"))
            .filter(|p| p.exists());

        Self {
            utils_root,
            signatures_base,
            functions_dir,
            types_dir,
            gdt_dir,
            die_dir,
            patterns_dir,
            workspace_root,
        }
    }

    /// A path under `subdir` naming `filename` whose `.fpk` sibling exists.
    fn signature_table_path(&self, filename: &str, subdir: &str) -> Option<PathBuf> {
        let packed = Path::new(filename).with_extension("fpk");
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(ref base) = self.signatures_base {
            roots.push(base.clone());
        }
        if let Some(ref root) = self.workspace_root {
            roots.push(root.join("utils").join("signatures"));
        }
        for base in roots {
            let mut dir = base;
            for part in subdir.split('/') {
                dir = dir.join(part);
            }
            if dir.join(&packed).exists() {
                return Some(dir.join(filename));
            }
        }
        None
    }
    /// Where `win_api_signatures.txt` would be.
    ///
    /// The text itself moved to `utils/source/typeinfo` and is not shipped; the
    /// caller opens `path.with_extension("fpk")` first, so what matters is that
    /// this names the directory the packed table lives in. It returns a path
    /// whose `.fpk` sibling exists before falling back to a real `.txt`.
    pub fn get_win_api_signatures_path(&self) -> Option<PathBuf> {
        let filename = "win_api_signatures.txt";
        if let Some(path) = self.signature_table_path(filename, "typeinfo/win32") {
            return Some(path);
        }
        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("win32").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("win32")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// `ntoskrnl_signatures.txt` (Windows kernel ntoskrnl/HAL API signatures), if present.
    pub fn get_ntoskrnl_signatures_path(&self) -> Option<PathBuf> {
        if let Some(path) = self.signature_table_path("ntoskrnl_signatures.txt", "typeinfo/win32") {
            return Some(path);
        }
        let filename = "ntoskrnl_signatures.txt";
        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("win32").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("win32")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// `wdk_signatures.txt` (pipe-separated Windows Driver Kit kernel-mode API
    /// signatures, extracted from angr's vendored WDK prototype JSON via
    /// `repack_signatures wdk-extract`), if present.
    pub fn get_wdk_signatures_path(&self) -> Option<PathBuf> {
        if let Some(path) = self.signature_table_path("wdk_signatures.txt", "typeinfo/win32") {
            return Some(path);
        }
        let filename = "wdk_signatures.txt";
        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("win32").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("win32")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// `generic_clib_signatures.txt` (pipe-separated generic C library signatures), if present.
    pub fn get_generic_clib_signatures_path(&self) -> Option<PathBuf> {
        if let Some(path) =
            self.signature_table_path("generic_clib_signatures.txt", "typeinfo/generic")
        {
            return Some(path);
        }
        let filename = "generic_clib_signatures.txt";
        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("generic").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("generic")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// `generic_clib_64_signatures.txt` (x86-64 generic C library signatures), if present.
    pub fn get_generic_clib_64_signatures_path(&self) -> Option<PathBuf> {
        if let Some(path) =
            self.signature_table_path("generic_clib_64_signatures.txt", "typeinfo/generic")
        {
            return Some(path);
        }
        let filename = "generic_clib_64_signatures.txt";
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("generic").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("generic")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// `mac_osx_signatures.txt` (macOS API signatures), if present.
    pub fn get_mac_osx_signatures_path(&self) -> Option<PathBuf> {
        if let Some(path) = self.signature_table_path("mac_osx_signatures.txt", "typeinfo/mac_10.9")
        {
            return Some(path);
        }
        let filename = "mac_osx_signatures.txt";
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo").join("mac_10.9").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("mac_10.9")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// Parent directory for Go API snapshot JSON files (`typeinfo/golang/`).
    ///
    /// Pass the result into `fission_signatures::golang_typeinfo::GoTypeinfoDatabase::load_for_binary`
    /// as `typeinfo_dir` (it will append `golang/` itself).
    pub fn get_golang_typeinfo_dir(&self) -> Option<PathBuf> {
        if let Some(ref base) = self.signatures_base {
            let path = base.join("typeinfo");
            if path.join("golang").exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root.join("utils").join("signatures").join("typeinfo");
            path.join("golang").exists().then_some(path)
        })
    }

    /// JSON file under the Windows typeinfo corpus (e.g. `base_types.json`).
    pub fn get_win32_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("typeinfo")
                .join("win32")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// JSON file under the DLL-ordinal-export-name corpus (e.g.
    /// `x86_ordinals.json`, extracted from RetDec's vendored ordinal tables
    /// via `repack_signatures ordinals-extract`).
    pub fn get_ordinals_json_path(&self, filename: &str) -> Option<PathBuf> {
        if let Some(ref base) = self.signatures_base {
            let path = base.join("ordinals").join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            let path = root
                .join("utils")
                .join("signatures")
                .join("ordinals")
                .join(filename);
            path.exists().then_some(path)
        })
    }

    /// JSON file under the Rust typeinfo corpus (e.g. `rust_structures.json`,
    /// extracted from `rust-common.gdt` via `repack_signatures gdt-structs`).
    pub fn get_rust_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.get_typeinfo_json_path_in("rust", filename)
    }

    /// JSON file under the generic (cross-platform C library) typeinfo
    /// corpus (e.g. `generic_clib_structures.json`).
    pub fn get_generic_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.get_typeinfo_json_path_in("generic", filename)
    }

    /// JSON file under the mac_10.9 typeinfo corpus (e.g.
    /// `mac_osx_structures.json`).
    pub fn get_mac_typeinfo_json_path(&self, filename: &str) -> Option<PathBuf> {
        self.get_typeinfo_json_path_in("mac_10.9", filename)
    }

    fn get_typeinfo_json_path_in(&self, subdir: &str, filename: &str) -> Option<PathBuf> {
        self.signatures_base
            .as_ref()
            .and_then(|base| {
                let path = base.join("typeinfo").join(subdir).join(filename);
                path.exists().then_some(path)
            })
            .or_else(|| {
                self.workspace_root.as_ref().and_then(|root| {
                    let path = root
                        .join("utils")
                        .join("signatures")
                        .join("typeinfo")
                        .join(subdir)
                        .join(filename);
                    path.exists().then_some(path)
                })
            })
    }

    /// Detect It Easy `.sg` mirror root (`detect-it-easy/`), if present.
    ///
    /// Resolution uses resolved DIE paths and workspace layout only — no cwd upward walks.
    #[must_use]
    pub fn die_mirror_root(&self) -> Option<PathBuf> {
        if let Some(die_json) = self.get_die_signatures_path() {
            let candidate = die_json.parent()?.join("detect-it-easy");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        if let Some(ref dd) = self.die_dir {
            let candidate = dd.join("detect-it-easy");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        if let Some(ref sb) = self.signatures_base {
            let candidate = sb.join("die").join("detect-it-easy");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        self.workspace_root.as_ref().and_then(workspace_die_mirror)
    }

    /// Find a file within search paths
    fn find_file_in_dirs(dirs: &[&str], filename: &str) -> Option<PathBuf> {
        crate::core::utils::find_file_in_dirs(dirs, filename)
    }

    /// The IDA FLIRT signature files (`*.sig`) in the user's own signature
    /// directories (`--signature-path`, `FISSION_SIGNATURE_PATH`). There is no
    /// bundle copy: Fission ships none, so a `.sig` is only ever the user's.
    pub fn all_flirt_signature_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for dir in crate::resource_roots::user_signature_dirs() {
            for path in Self::flirt_signatures_in_dir(&dir) {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        paths
    }

    /// The `*.sig` files directly in `dir` (extension compared without case),
    /// sorted so the order never depends on the filesystem.
    pub(crate) fn flirt_signatures_in_dir(dir: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("sig"))
            })
            .collect();
        paths.sort();
        paths
    }

    /// Every native FunctionDB FPK under the resolved FunctionDB directory.
    /// Sorted for deterministic load and error ordering.
    pub fn all_function_database_paths(&self) -> Vec<PathBuf> {
        self.all_database_paths_in(self.functions_dir.as_deref())
    }

    pub fn all_type_database_paths(&self) -> Vec<PathBuf> {
        self.all_database_paths_in(self.types_dir.as_deref())
    }

    fn all_database_paths_in(&self, dir: Option<&Path>) -> Vec<PathBuf> {
        let Some(dir) = dir else {
            return Vec::new();
        };
        let mut paths = Vec::new();
        collect_function_fpks(dir, &mut paths);
        paths.sort();
        paths.dedup();
        paths
    }

    // ========================================================================
    // GDT Resolution
    // ========================================================================

    /// Get primary GDT (Ghidra Data Type) file path.
    pub fn get_gdt_path(&self, is_64bit: bool) -> Option<PathBuf> {
        let filename = if is_64bit {
            "windows_vs12_64.gdt"
        } else {
            "windows_vs12_32.gdt"
        };

        if let Some(ref gdt_dir) = self.gdt_dir {
            let path = gdt_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }

        if !self.uses_legacy_search() {
            return None;
        }
        for prefix in GDT_SEARCH_PREFIXES {
            let path = Path::new(prefix).join(filename);
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    /// Discover all applicable GDT files for the target platform and compiler.
    ///
    /// Returns an ordered list: primary platform GDT first, then supplementary
    /// GDTs (generic C, Rust, Go, macOS) if present in the typeinfo tree.
    pub fn get_all_gdt_paths(
        &self,
        is_64bit: bool,
        format: Option<&str>,
        compiler_id: Option<&str>,
    ) -> Vec<PathBuf> {
        let mut paths = Vec::new();

        let is_pe = format
            .map(|f| f.to_ascii_uppercase().starts_with("PE"))
            .unwrap_or(false);
        let is_macho = format
            .map(|f| {
                f.to_ascii_uppercase().starts_with("MACH")
                    || f.to_ascii_uppercase().starts_with("MACHO")
            })
            .unwrap_or(false);
        let compiler = compiler_id.unwrap_or("").to_ascii_lowercase();

        // Primary platform GDT
        if is_pe {
            if let Some(p) = self.get_gdt_path(is_64bit) {
                paths.push(p);
            }
        }

        // Generic C library GDT — applicable to all platforms
        let generic_name = if is_64bit {
            "generic_clib_64.gdt"
        } else {
            "generic_clib.gdt"
        };
        if let Some(p) = self.find_typeinfo_file(generic_name) {
            paths.push(p);
        }

        // Rust
        if compiler.contains("rust") || compiler.contains("rustc") {
            if let Some(p) = self.find_typeinfo_file("rust-common.gdt") {
                paths.push(p);
            }
        }

        // Go
        if compiler.contains("go") || compiler.contains("golang") {
            // Pick the latest golang GDT available. The two hard-coded names
            // this used to try, 1.25 and 1.24, are the two the archive does not
            // ship -- it carries 1.15 through 1.23 -- so a Go binary got no GDT
            // at all. Ask what is there instead of naming versions.
            if let Some(p) = self.latest_golang_gdt() {
                paths.push(p);
            }
        }

        // macOS
        if is_macho {
            if let Some(p) = self.find_typeinfo_file("mac_osx.gdt") {
                paths.push(p);
            }
        }

        paths
    }

    /// Highest-versioned `golang_1.<minor>_anybit_any.gdt` present, if any.
    ///
    /// Versions are compared numerically on the minor component: sorting the
    /// names as text would rank `golang_1.9` above `golang_1.23`.
    fn latest_golang_gdt(&self) -> Option<PathBuf> {
        let mut best: Option<(u32, PathBuf)> = None;
        for dir in self
            .signatures_base
            .as_ref()
            .map(|base| base.join("typeinfo").join("golang"))
            .into_iter()
            .chain(self.workspace_root.as_ref().map(|root| {
                root.join("utils")
                    .join("signatures")
                    .join("typeinfo")
                    .join("golang")
            }))
        {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some(minor) = name
                    .strip_prefix("golang_1.")
                    .and_then(|rest| rest.strip_suffix("_anybit_any.gdt"))
                    .and_then(|minor| minor.parse::<u32>().ok())
                else {
                    continue;
                };
                if best.as_ref().is_none_or(|(seen, _)| minor > *seen) {
                    best = Some((minor, entry.path()));
                }
            }
            if best.is_some() {
                return best.map(|(_, path)| path);
            }
        }
        best.map(|(_, path)| path)
    }

    /// Search all `typeinfo/` subdirectories for a specific GDT or JSON file.
    fn find_typeinfo_file(&self, filename: &str) -> Option<PathBuf> {
        let subdirs = ["win32", "generic", "golang", "mac_10.9", "rust"];
        if let Some(ref base) = self.signatures_base {
            for subdir in &subdirs {
                let path = base.join("typeinfo").join(subdir).join(filename);
                if path.exists() {
                    return Some(path);
                }
            }
        }
        self.workspace_root.as_ref().and_then(|root| {
            for subdir in &subdirs {
                let path = root
                    .join("utils")
                    .join("signatures")
                    .join("typeinfo")
                    .join(subdir)
                    .join(filename);
                if path.exists() {
                    return Some(path);
                }
            }
            None
        })
    }

    // ========================================================================
    // DIE Signatures Resolution
    // ========================================================================

    /// Get DIE signature database path
    pub fn get_die_signatures_path(&self) -> Option<PathBuf> {
        let filename = "pe_signatures.json";

        if let Some(ref die_dir) = self.die_dir {
            let path = die_dir.join(filename);
            if path.exists() {
                return Some(path);
            }
        }

        if !self.uses_legacy_search() {
            return None;
        }
        Self::find_file_in_dirs(DIE_SEARCH_DIRS, filename)
    }

    // ========================================================================
    // Pattern Signatures Resolution
    // ========================================================================

    /// `filename` in the resolved bundle's `patterns/` directory, if the
    /// bundle has one and it holds the file. The copy compiled into the
    /// binary is the fallback, through `ResourceProvider::pattern_file`.
    pub fn get_pattern_file(&self, filename: &str) -> Option<PathBuf> {
        let path = self.patterns_dir.as_ref()?.join(filename);
        path.is_file().then_some(path)
    }

    // ========================================================================
    // Utility
    // ========================================================================

    /// Check if paths are properly configured
    pub fn is_configured(&self) -> bool {
        self.gdt_dir.is_some() || self.die_dir.is_some()
    }

    /// Get summary of configured paths
    pub fn summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("Workspace: {:?}", self.workspace_root));
        lines.push(format!("GDT Dir:   {:?}", self.gdt_dir));
        lines.push(format!("DIE Dir:   {:?}", self.die_dir));
        lines.push(format!("Patterns:  {:?}", self.patterns_dir));
        lines.join("\n")
    }
}

/// Find the Sleigh specification directory for the Ghidra decompiler.
///
/// Search order:
/// 1. `FISSION_SLA_DIR` environment variable
/// 2. CWD / `ghidra_decompiler/languages` (and `../` parent)
/// 3. Executable parent dir / same relative candidates  
/// 4. Falls back to the literal string `"ghidra_decompiler/languages"`
pub fn find_sla_dir() -> String {
    const RELATIVE_CANDIDATES: &[&str] = &[
        "ghidra_decompiler/languages",
        "../ghidra_decompiler/languages",
        "../../ghidra_decompiler/languages",
        "../../../ghidra_decompiler/languages",
    ];

    // 1. Environment variable
    if let Ok(env_path) = std::env::var("FISSION_SLA_DIR") {
        let p = Path::new(&env_path);
        if p.is_dir() {
            return env_path;
        }
    }

    // 2. CWD-relative
    if let Ok(cwd) = std::env::current_dir() {
        for candidate in RELATIVE_CANDIDATES {
            let path = cwd.join(candidate);
            if path.is_dir() {
                return path.to_string_lossy().into_owned();
            }
        }
    }

    // 3. Exe-relative
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for candidate in RELATIVE_CANDIDATES {
            let path = exe_dir.join(candidate);
            if path.is_dir() {
                return path.to_string_lossy().into_owned();
            }
        }
    }

    // 4. Fallback
    RELATIVE_CANDIDATES[0].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_database_paths_are_discovered_recursively_and_sorted() {
        let root = fission_util::tempdir::tempdir().unwrap();
        let functions = root.path().join("databases/functions");
        let dataset = functions.join("zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2");
        std::fs::create_dir_all(&dataset).unwrap();
        std::fs::write(dataset.join("functions.fpk"), b"not-opened").unwrap();
        std::fs::write(functions.join("notes.txt"), b"ignored").unwrap();
        let config = PathConfig {
            utils_root: None,
            signatures_base: None,
            functions_dir: Some(functions.clone()),
            types_dir: None,
            gdt_dir: None,
            die_dir: None,
            patterns_dir: None,
            workspace_root: None,
        };
        assert_eq!(
            config.all_function_database_paths(),
            vec![dataset.join("functions.fpk")]
        );
    }

    #[test]
    fn type_database_paths_are_discovered_recursively_and_sorted() {
        let root = fission_util::tempdir::tempdir().unwrap();
        let types = root.path().join("databases/types");
        let dataset = types.join("zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2");
        std::fs::create_dir_all(&dataset).unwrap();
        std::fs::write(dataset.join("types.fpk"), b"not-opened").unwrap();
        std::fs::write(types.join("notes.txt"), b"ignored").unwrap();
        let config = PathConfig {
            utils_root: None,
            signatures_base: None,
            functions_dir: None,
            types_dir: Some(types.clone()),
            gdt_dir: None,
            die_dir: None,
            patterns_dir: None,
            workspace_root: None,
        };
        assert_eq!(
            config.all_type_database_paths(),
            vec![dataset.join("types.fpk")]
        );
    }

    #[test]
    fn test_path_config_detect() {
        let _guard = crate::core::resource_roots::resource_env_lock();
        let config = PathConfig::detect();
        // Should at least detect workspace if running from project
        println!("PathConfig:\n{}", config.summary());
    }

    /// The probed directories are every directory the configuration
    /// resolved, the workspace fallbacks, and a tree above every entry of
    /// the working-directory search lists.
    #[test]
    fn the_probed_directories_cover_every_resolved_and_searched_one() {
        let resolved = |name: &str| Some(PathBuf::from("/bundle").join(name));
        let config = PathConfig {
            utils_root: resolved("utils"),
            signatures_base: resolved("signatures"),
            functions_dir: resolved("functions"),
            types_dir: resolved("types"),
            gdt_dir: resolved("gdt"),
            die_dir: resolved("die"),
            patterns_dir: resolved("patterns"),
            workspace_root: Some(PathBuf::from("/work")),
        };
        let probed = config.probed_resource_dirs();
        for expected in [
            "/bundle/utils",
            "/bundle/signatures",
            "/bundle/functions",
            "/bundle/types",
            "/bundle/gdt",
            "/bundle/die",
            "/bundle/patterns",
            "/work/utils",
            "/work/signatures",
            "/work/databases",
        ] {
            assert!(
                probed.contains(&PathBuf::from(expected)),
                "{expected} is not probed: {probed:?}"
            );
        }

        // `./x` and `x` are one directory.
        let plain = |path: &Path| -> PathBuf {
            path.components()
                .filter(|part| !matches!(part, std::path::Component::CurDir))
                .collect()
        };
        let nothing = PathConfig {
            utils_root: None,
            signatures_base: None,
            functions_dir: None,
            types_dir: None,
            gdt_dir: None,
            die_dir: None,
            patterns_dir: None,
            workspace_root: None,
        };
        let searched_from: Vec<PathBuf> = nothing
            .probed_resource_dirs()
            .iter()
            .map(|dir| plain(dir))
            .collect();
        assert_eq!(searched_from.len(), 2 * LEGACY_SEARCH_ROOTS.len());
        let lists = [DIE_SEARCH_DIRS, GDT_SEARCH_PREFIXES];
        for searched in lists.into_iter().flatten() {
            let searched = plain(Path::new(searched));
            assert!(
                searched_from.iter().any(|tree| searched.starts_with(tree)),
                "{} lies under no probed directory: {searched_from:?}",
                searched.display()
            );
        }
    }
}
