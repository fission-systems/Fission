//! Walk a folder and say which files are programs.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use fission_loader::loader::containers::archive::is_archive;
use fission_loader::loader::macho::default_universal_slice_range;
use fission_loader::loader::pipeline::{LoaderPipeline, LoaderRoute};
use fission_util::sha256::sha256;

/// What `decomp-dir` does with one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FileClass {
    /// The loader reads it.
    Program,
    /// Not attempted, with the reason.
    Skipped(String),
    /// A program format the loader names but cannot load.
    Unloadable(String),
}

#[derive(Clone, Debug)]
pub(crate) struct ScanEntry {
    /// Path relative to the input folder.
    pub(crate) rel: PathBuf,
    pub(crate) path: PathBuf,
    pub(crate) class: FileClass,
    /// SHA-256 hex of the bytes; empty for a skipped entry.
    pub(crate) hash: String,
    // Read by the scheduler.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) size: u64,
}

pub(crate) fn classify(bytes: &[u8]) -> FileClass {
    // A universal file holds programs or static libraries: judge the slice the
    // loader would take.
    let image = default_universal_slice_range(bytes)
        .and_then(|range| bytes.get(range))
        .unwrap_or(bytes);
    if is_archive(image) {
        return FileClass::Skipped("archive".to_string());
    }
    match LoaderPipeline::route(bytes) {
        Ok(LoaderRoute::Executable(_)) => FileClass::Program,
        Ok(LoaderRoute::Container(container)) => {
            FileClass::Skipped(format!("container ({})", container.as_str()))
        }
        Ok(LoaderRoute::KnownUnsupported(family)) => {
            FileClass::Unloadable(format!("unsupported loader family ({family:?})"))
        }
        Err(_) => FileClass::Skipped("not a program".to_string()),
    }
}

/// Every entry under `dir` that is not a directory it could list, sorted by the
/// bytes of its relative path. `skip` holds paths relative to `dir`; a
/// directory in it leaves out everything below.
pub(crate) fn scan(dir: &Path, skip: &[PathBuf]) -> Result<Vec<ScanEntry>> {
    let listing = std::fs::read_dir(dir)
        .with_context(|| format!("cannot read the input directory {}", dir.display()))?;
    let skip: Vec<PathBuf> = skip
        .iter()
        .map(|path| {
            path.components()
                .filter(|part| !matches!(part, Component::CurDir))
                .collect()
        })
        .collect();
    let mut entries = Vec::new();
    walk(listing, Path::new(""), dir, &skip, &mut entries);
    entries.sort_by(|a, b| {
        a.rel
            .as_os_str()
            .as_encoded_bytes()
            .cmp(b.rel.as_os_str().as_encoded_bytes())
    });
    Ok(entries)
}

fn walk(
    listing: std::fs::ReadDir,
    rel: &Path,
    dir: &Path,
    skip: &[PathBuf],
    entries: &mut Vec<ScanEntry>,
) {
    for item in listing {
        let item = match item {
            Ok(item) => item,
            Err(error) => {
                entries.push(unread(rel.to_path_buf(), dir.join(rel), &error));
                continue;
            }
        };
        let path = item.path();
        let rel = rel.join(item.file_name());
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                entries.push(unread(rel, path, &error));
                continue;
            }
        };
        let asked = skip.iter().any(|skipped| rel.starts_with(skipped));
        if metadata.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(below) => walk(below, &rel, dir, skip, entries),
                Err(error) => entries.push(unread(rel, path, &error)),
            }
            continue;
        }
        let size = metadata.len();
        let mut hash = String::new();
        let class = if asked {
            FileClass::Skipped("--skip".to_string())
        } else if metadata.is_symlink() {
            FileClass::Skipped("symbolic link".to_string())
        } else if !metadata.is_file() {
            // A FIFO or a device: reading it could block forever.
            FileClass::Skipped("not a regular file".to_string())
        } else {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let class = classify(&bytes);
                    if !matches!(class, FileClass::Skipped(_)) {
                        hash = hex_sha256(&bytes);
                    }
                    class
                }
                Err(error) => FileClass::Skipped(format!("cannot read: {error}")),
            }
        };
        entries.push(ScanEntry {
            rel,
            path,
            class,
            hash,
            size,
        });
    }
}

/// SHA-256 of `bytes`, in hex.
pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    sha256(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unread(rel: PathBuf, path: PathBuf, error: &std::io::Error) -> ScanEntry {
    ScanEntry {
        rel,
        path,
        class: FileClass::Skipped(format!("cannot read: {error}")),
        hash: String::new(),
        size: 0,
    }
}

/// Refuse an output folder that is the input folder or lies inside it.
pub(crate) fn check_output_location(dir: &Path, out: &Path) -> Result<()> {
    let input = dir
        .canonicalize()
        .with_context(|| format!("cannot read the input directory {}", dir.display()))?;
    if resolve_existing_prefix(out)?.starts_with(&input) {
        bail!(
            "the output directory {} is inside the input directory {}; choose one outside it",
            out.display(),
            dir.display()
        );
    }
    Ok(())
}

/// `path`, which may not exist yet, with its longest existing prefix
/// canonicalized.
fn resolve_existing_prefix(path: &Path) -> Result<PathBuf> {
    let absolute =
        std::path::absolute(path).with_context(|| format!("cannot resolve {}", path.display()))?;
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    while !existing.exists() {
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            break;
        };
        missing.push(name);
        existing = parent;
    }
    let mut resolved = existing
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", path.display()))?;
    resolved.extend(missing.into_iter().rev());
    Ok(resolved)
}

/// `<out>/files/<rel>.c`, or `.json`. The extension is added, never replaced,
/// so `a.so` and `a.bin` keep separate outputs.
pub(crate) fn output_path(out: &Path, rel: &Path, json: bool) -> PathBuf {
    let mut path = out.join("files").join(rel).into_os_string();
    path.push(if json { ".json" } else { ".c" });
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_util::tempdir::tempdir;

    fn skipped(reason: &str) -> FileClass {
        FileClass::Skipped(reason.to_string())
    }

    fn entry<'a>(entries: &'a [ScanEntry], rel: &str) -> &'a ScanEntry {
        entries
            .iter()
            .find(|entry| entry.rel == Path::new(rel))
            .unwrap_or_else(|| panic!("no entry for {rel}"))
    }

    fn rels(entries: &[ScanEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| entry.rel.to_string_lossy().replace('\\', "/"))
            .collect()
    }

    #[test]
    fn classify_tells_programs_containers_and_text_apart() {
        let elf = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/typedb_project_x86_64.so"
        ))
        .unwrap();
        assert_eq!(classify(&elf), FileClass::Program);
        assert!(matches!(
            classify(b"PK\x03\x04rest of a zip"),
            FileClass::Skipped(_)
        ));
        assert_eq!(classify(b"!<arch>\nmember"), skipped("archive"));
        assert_eq!(classify(b"just some notes\n"), skipped("not a program"));
        assert_eq!(classify(b""), skipped("not a program"));
    }

    #[test]
    fn a_universal_static_library_is_skipped() {
        // One arm64 slice at offset 64 holding an `ar` archive.
        let library = b"!<arch>\nmember";
        let mut fat = Vec::new();
        for word in [
            0xcafe_babe_u32,
            1,
            0x0100_000c,
            0,
            64,
            library.len() as u32,
            3,
        ] {
            fat.extend_from_slice(&word.to_be_bytes());
        }
        fat.resize(64, 0);
        fat.extend_from_slice(library);
        assert_eq!(classify(&fat), skipped("archive"));
    }

    #[test]
    fn scan_is_sorted_and_honors_skip() {
        let tree = tempdir().unwrap();
        std::fs::create_dir(tree.path().join("b")).unwrap();
        std::fs::create_dir(tree.path().join("c")).unwrap();
        for name in ["b/x", "c/y", "c/z", "a", "gone"] {
            std::fs::write(tree.path().join(name), "text").unwrap();
        }
        let skip = [PathBuf::from("./gone"), PathBuf::from("c")];
        let entries = scan(tree.path(), &skip).unwrap();
        assert_eq!(rels(&entries), ["a", "b/x", "c/y", "c/z", "gone"]);
        assert_eq!(entry(&entries, "a").class, skipped("not a program"));
        for rel in ["gone", "c/y", "c/z"] {
            assert_eq!(entry(&entries, rel).class, skipped("--skip"), "{rel}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_does_not_follow_symbolic_links() {
        let tree = tempdir().unwrap();
        std::fs::create_dir(tree.path().join("d")).unwrap();
        std::fs::write(tree.path().join("d/x"), "text").unwrap();
        std::os::unix::fs::symlink(tree.path().join("d"), tree.path().join("link")).unwrap();
        let entries = scan(tree.path(), &[]).unwrap();
        assert_eq!(rels(&entries), ["d/x", "link"]);
        assert_eq!(entry(&entries, "link").class, skipped("symbolic link"));
    }

    #[test]
    fn a_program_carries_the_hash_of_its_bytes() {
        let tree = tempdir().unwrap();
        std::fs::write(tree.path().join("p"), b"\x7fELFrest").unwrap();
        let entries = scan(tree.path(), &[]).unwrap();
        assert_eq!(entries[0].class, FileClass::Program);
        assert_eq!(entries[0].size, 8);
        assert_eq!(entries[0].hash.len(), 64);
    }

    #[test]
    fn output_inside_the_input_is_refused() {
        let root = tempdir().unwrap();
        let dir = root.path().join("in");
        std::fs::create_dir(&dir).unwrap();
        for out in [dir.clone(), dir.join("out"), dir.join("a/b")] {
            assert!(check_output_location(&dir, &out).is_err(), "{out:?}");
        }
        check_output_location(&dir, &root.path().join("out")).unwrap();
        check_output_location(&dir, &dir.join("../in-results")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_entry_is_reported_and_the_walk_goes_on() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tree = tempdir().unwrap();
        std::fs::create_dir(tree.path().join("closed")).unwrap();
        std::fs::write(tree.path().join("secret"), "text").unwrap();
        std::fs::write(tree.path().join("open"), "text").unwrap();
        let mode = |name: &str, bits: u32| {
            std::fs::set_permissions(
                tree.path().join(name),
                std::fs::Permissions::from_mode(bits),
            )
            .unwrap();
        };
        mode("closed", 0o000);
        mode("secret", 0o000);
        let entries = scan(tree.path(), &[]);
        mode("closed", 0o700);
        let entries = entries.unwrap();
        assert_eq!(rels(&entries), ["closed", "open", "secret"]);
        for name in ["closed", "secret"] {
            assert!(
                matches!(&entry(&entries, name).class,
                    FileClass::Skipped(reason) if reason.starts_with("cannot read: ")),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn odd_names_get_distinct_outputs() {
        use std::os::unix::ffi::OsStrExt;
        let names: [&[u8]; 4] = [b"a b", b"a_b", b"n\xff", b"n\xfe"];
        let outputs: std::collections::BTreeSet<PathBuf> = names
            .iter()
            .map(|name| {
                let rel = Path::new(std::ffi::OsStr::from_bytes(name));
                output_path(Path::new("out"), rel, false)
            })
            .collect();
        assert_eq!(outputs.len(), names.len());
        assert_eq!(
            output_path(Path::new("out"), Path::new("lib/x.so"), true),
            Path::new("out/files/lib/x.so.json")
        );
    }
}
