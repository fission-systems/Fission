//! The SLEIGH specification source, compiled into the binary ([ADR 0022]).
//!
//! This crate's directory is the spec tree (`languages/`,
//! `ghidra_language_manifest.json`, `compiled.sha256`; see `README.md`).
//! `build.rs` packs it into one zstd-compressed archive. Everything that reads
//! specs reads files from a directory, so [`materialize`] unpacks the archive
//! once into a per-version directory under a cache and returns that
//! directory. The `.sla` images are not in it: `fission-sleigh` compiles each
//! language from this source on first use and checks it against
//! `compiled.sha256`.
//!
//! A spec root given explicitly (`FISSION_SLEIGH_SPEC_DIR`, `--resource-root`,
//! an installed bundle) is resolved before this; see
//! `fission_core::resource_roots::find_sleigh_specs_root`.
//!
//! [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md

use std::io;
use std::path::{Path, PathBuf};

mod archive;

static COMPRESSED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/specs.zst"));

/// The first 32 hex digits of the BLAKE3 digest of the uncompressed archive.
/// Two builds embed the same spec tree exactly when their ids are equal.
pub const ID: &str = env!("FISSION_SLEIGH_SPECS_ID");

/// Length of the uncompressed archive, which bounds decompression.
const UNCOMPRESSED_LEN: &str = env!("FISSION_SLEIGH_SPECS_LEN");

/// Written last into a materialized tree; a directory without it is
/// incomplete and never used.
const COMPLETE_MARKER: &str = ".fission-sleigh-specs-complete";

/// Size of the compressed archive compiled into the binary, in bytes.
#[must_use]
pub fn compressed_len() -> usize {
    COMPRESSED.len()
}

/// Every embedded file as `(path relative to the spec root, contents)`, in
/// path order. Decompresses the archive and checks that it reads back whole
/// and that it is the archive [`ID`] names.
pub fn files() -> io::Result<Vec<(String, Vec<u8>)>> {
    let capacity: usize = UNCOMPRESSED_LEN
        .parse()
        .map_err(|_| invalid("embedded length is not a number".into()))?;
    let packed = zstd::bulk::decompress(COMPRESSED, capacity)?;
    if packed.len() != capacity {
        return Err(invalid(format!(
            "archive is {} bytes, expected {capacity}",
            packed.len()
        )));
    }
    if !fission_util::blake3::hash(&packed).to_hex().starts_with(ID) {
        return Err(invalid("archive digest does not match its id".into()));
    }
    let records = archive::records(&packed).map_err(invalid)?;
    Ok(records
        .into_iter()
        .map(|(path, contents)| (path.to_string(), contents.to_vec()))
        .collect())
}

/// The embedded spec tree as a directory: `<cache_base>/<ID>`, unpacked on
/// the first call that finds it missing.
///
/// The directory is filled under a temporary name and renamed into place once
/// complete, so concurrent processes never read a half-written tree; when
/// several unpack at once, the first rename wins and the others discard their
/// copy.
pub fn materialize(cache_base: &Path) -> io::Result<PathBuf> {
    let target = cache_base.join(ID);
    if target.join(COMPLETE_MARKER).is_file() {
        return Ok(target);
    }
    std::fs::create_dir_all(cache_base)?;
    let staging = fission_util::tempdir::tempdir_in(cache_base)?;
    for (path, contents) in files()? {
        let dest = staging.path().join(&path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, contents)?;
    }
    std::fs::write(staging.path().join(COMPLETE_MARKER), ID)?;

    if target.exists() && !target.join(COMPLETE_MARKER).is_file() {
        // An incomplete tree left by a process that died mid-rename on a
        // platform where rename is not atomic. Never read; replace it.
        let _ = std::fs::remove_dir_all(&target);
    }
    match std::fs::rename(staging.path(), &target) {
        Ok(()) => {
            // The tree now lives at `target`; nothing left to clean up.
            std::mem::forget(staging);
            Ok(target)
        }
        // Another process got there first; its tree is the same archive.
        Err(_) if target.join(COMPLETE_MARKER).is_file() => Ok(target),
        Err(e) => Err(e),
    }
}

/// Whether `root` is a complete tree [`materialize`] unpacked from this
/// binary's archive. Such a tree's content is fixed by [`ID`], so anything
/// derived from it can be keyed by the id alone.
#[must_use]
pub fn is_embedded_tree(root: &Path) -> bool {
    root.file_name().is_some_and(|name| name == ID)
        && std::fs::read(root.join(COMPLETE_MARKER)).is_ok_and(|id| id == ID.as_bytes())
}

/// Name of the digest manifest at the spec root: one `<sha256>  <arch>/<entry>`
/// line per language that has a compiled form, `#` comments allowed.
pub const DIGEST_MANIFEST: &str = "compiled.sha256";

/// The entries of a digest manifest ([`DIGEST_MANIFEST`]) as
/// `<arch>/<entry>` → lowercase hex SHA-256 of the entry's packed element
/// stream (a `.sla` image after its `sla\x04` header, inflated). A malformed
/// or repeated line is an error naming its line number.
pub fn parse_digest_manifest(
    text: &str,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = number + 1;
        let (digest, entry) = line
            .split_once("  ")
            .ok_or_else(|| format!("line {number}: expected `<digest>  <entry>`"))?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("line {number}: not a lowercase SHA-256: {digest}"));
        }
        if out.insert(entry.to_string(), digest.to_string()).is_some() {
            return Err(format!("line {number}: {entry} listed twice"));
        }
    }
    Ok(out)
}

fn invalid(reason: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("embedded SLEIGH specs: {reason}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_archive_holds_the_spec_source_and_no_sla() {
        let files = files().expect("embedded archive reads back");
        let paths: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
        assert!(paths.windows(2).all(|w| w[0] < w[1]), "not in path order");
        let slaspecs = paths.iter().filter(|p| p.ends_with(".slaspec")).count();
        assert!(slaspecs > 100, "only {slaspecs} .slaspec embedded");
        for required in [
            "ghidra_language_manifest.json",
            "compiled.sha256",
            "languages/x86/x86-64.slaspec",
            "languages/x86/x86-64-gcc.cspec",
            "languages/x86/x86.ldefs",
            "languages/AARCH64/AARCH64.slaspec",
            "languages/ARM/ARM8_le.slaspec",
        ] {
            assert!(paths.contains(&required), "{required} not embedded");
        }
        assert!(
            !paths.iter().any(|p| p.ends_with(".sla")),
            "a .sla embedded"
        );
        assert!(
            !paths
                .iter()
                .any(|p| p.split('/').any(|c| c.starts_with('.'))),
            "a dot file embedded"
        );
    }

    #[test]
    fn the_embedded_files_are_the_checked_in_ones() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for (path, contents) in files().expect("embedded archive reads back") {
            let on_disk = std::fs::read(root.join(&path))
                .unwrap_or_else(|e| panic!("{path}: embedded but not checked in: {e}"));
            assert!(on_disk == contents, "{path}: embedded copy differs");
        }
    }

    #[test]
    fn materialize_unpacks_once_and_reuses_the_tree() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let first = materialize(base.path()).expect("unpack");
        assert_eq!(first, base.path().join(ID));
        assert!(first.join("languages/x86/x86-64.slaspec").is_file());
        assert!(first.join(COMPLETE_MARKER).is_file());
        assert!(is_embedded_tree(&first));
        assert!(!is_embedded_tree(base.path()));

        // A second call finds the marker and does not rewrite the tree.
        let probe = first.join("languages/x86/x86-64.slaspec");
        std::fs::write(&probe, b"left alone").unwrap();
        assert_eq!(materialize(base.path()).unwrap(), first);
        assert_eq!(std::fs::read(&probe).unwrap(), b"left alone");

        // No staging directories are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(ID)]);
    }

    #[test]
    fn a_tree_without_its_marker_is_replaced() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let partial = base.path().join(ID);
        std::fs::create_dir_all(partial.join("languages")).unwrap();
        std::fs::write(partial.join("languages/half.sinc"), b"x").unwrap();
        let tree = materialize(base.path()).expect("unpack over a partial tree");
        assert!(tree.join(COMPLETE_MARKER).is_file());
        assert!(!tree.join("languages/half.sinc").exists());
        assert!(tree.join("languages/x86/x86-64.slaspec").is_file());
    }

    #[test]
    fn concurrent_materializations_agree() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| materialize(base.path())))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for result in results {
            assert_eq!(result.expect("unpack"), base.path().join(ID));
        }
        assert!(base.path().join(ID).join(COMPLETE_MARKER).is_file());
    }

    #[test]
    fn the_digest_manifest_parses_and_rejects_malformed_lines() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(DIGEST_MANIFEST))
                .unwrap();
        let digests = parse_digest_manifest(&text).expect("checked-in manifest parses");
        assert!(digests.len() > 100, "only {} entries", digests.len());
        assert!(digests.contains_key("x86/x86-64"));
        assert!(!digests.keys().any(|k| k.starts_with("Toy/")));

        let good = format!("# c\n{}  a/b\n", "0".repeat(64));
        assert_eq!(parse_digest_manifest(&good).unwrap().len(), 1);
        for bad in [
            format!("{}  a/b", "0".repeat(63)),
            format!("{}  a/b", "A".repeat(64)),
            format!("{} a/b", "0".repeat(64)),
            format!("{0}  a/b\n{0}  a/b", "0".repeat(64)),
        ] {
            assert!(parse_digest_manifest(&bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn records_refuse_paths_outside_the_root() {
        for bad in ["../x", "/etc/x", "a//b", "a/./b", "a\\b", ""] {
            let mut packed = archive::MAGIC.to_vec();
            archive::push_file(&mut packed, bad, b"x");
            assert!(archive::records(&packed).is_err(), "{bad:?} accepted");
        }
        let mut packed = archive::MAGIC.to_vec();
        archive::push_file(&mut packed, "languages/x/y.sinc", b"abc");
        assert!(archive::records(&packed[..packed.len() - 1]).is_err());
        assert_eq!(
            archive::records(&packed).unwrap(),
            vec![("languages/x/y.sinc", b"abc".as_slice())]
        );
    }
}
