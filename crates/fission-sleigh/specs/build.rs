//! Packs the spec source next to this file into one zstd-compressed archive
//! in `OUT_DIR` for `include_bytes!`, and names it by the BLAKE3 digest of
//! the uncompressed archive (`FISSION_SLEIGH_SPECS_ID`).
//!
//! Packed: everything under `languages/` and the two top-level files the
//! runtime reads (`ghidra_language_manifest.json`, `compiled.sha256`). Not
//! packed: compiled `.sla` images, the crate's own files, the README and
//! integrity manifest, and dot files (`.DS_Store`). Files are taken in path
//! order, so the archive and its digest do not depend on the order the
//! filesystem lists them in.

use std::path::{Path, PathBuf};

#[path = "src/archive.rs"]
mod archive;

const TOP_LEVEL_FILES: &[&str] = &["ghidra_language_manifest.json", "compiled.sha256"];

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect(root, &path, out);
        } else if path.extension().is_none_or(|e| e != "sla") {
            let rel = path
                .strip_prefix(root)
                .expect("under the spec root")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8 spec path"))
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, path));
        }
    }
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    println!("cargo::rerun-if-changed=languages");
    for name in TOP_LEVEL_FILES {
        println!("cargo::rerun-if-changed={name}");
    }

    let mut files = Vec::new();
    collect(&root, &root.join("languages"), &mut files);
    for name in TOP_LEVEL_FILES {
        files.push((name.to_string(), root.join(name)));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        files
            .iter()
            .filter(|(p, _)| p.ends_with(".slaspec"))
            .count()
            > 100,
        "fewer than 100 .slaspec under {}",
        root.join("languages").display()
    );

    let mut packed = archive::MAGIC.to_vec();
    for (rel, path) in &files {
        let contents =
            std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        archive::push_file(&mut packed, rel, &contents);
    }
    let id = fission_util::blake3::hash(&packed).to_hex();

    // Level 19: the archive is ~17 MB of text and compresses to ~1.2 MB.
    let compressed = zstd::bulk::compress(&packed, 19).expect("zstd compress the spec archive");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("specs.zst");
    std::fs::write(&out, compressed).expect("write the spec archive");
    println!("cargo::rustc-env=FISSION_SLEIGH_SPECS_ID={}", &id[..32]);
    println!("cargo::rustc-env=FISSION_SLEIGH_SPECS_LEN={}", packed.len());
}
