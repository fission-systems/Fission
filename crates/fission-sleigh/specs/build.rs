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

/// Processor directories `MANIFEST.sha256.json` records as imported from
/// Unlace (`"source_path": "coleleavitt/unlace@<sha>:specs/Ghidra/Processors/<dir>/..."`).
fn imported_processors(integrity_manifest: &str) -> Vec<String> {
    const MARK: &str = ":specs/Ghidra/Processors/";
    let mut out: Vec<String> = integrity_manifest
        .lines()
        .filter(|line| line.contains("\"source_path\": \"coleleavitt/unlace@"))
        .filter_map(|line| {
            let rest = &line[line.find(MARK)? + MARK.len()..];
            Some(rest[..rest.find('/')?].to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `(language id, processor, entry id)` for every entry of the language
/// manifest, read from its pretty-printed form: an entry's `"processor"` and
/// `"entry_id"` lines come before its `"language_ids"` array, one id per
/// line. A fission-core test checks the result against a JSON parse of the
/// same file.
fn language_entries(language_manifest: &str) -> Vec<(String, String, String)> {
    let value = |line: &str| {
        let v = line.trim().trim_end_matches(',');
        v.strip_prefix('"')?.strip_suffix('"').map(str::to_string)
    };
    let mut out = Vec::new();
    let mut processor = None;
    let mut entry_id = None;
    let mut in_ids = false;
    for line in language_manifest.lines() {
        let t = line.trim();
        if in_ids {
            if t.starts_with(']') {
                in_ids = false;
            } else if let (Some(id), Some(p), Some(e)) =
                (value(t), processor.as_ref(), entry_id.as_ref())
            {
                out.push((id, String::clone(p), String::clone(e)));
            }
        } else if let Some(rest) = t.strip_prefix("\"processor\": ") {
            processor = value(rest);
            entry_id = None;
        } else if let Some(rest) = t.strip_prefix("\"entry_id\": ") {
            entry_id = value(rest);
        } else if t == "\"language_ids\": [" {
            in_ids = true;
        }
    }
    out
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    println!("cargo::rerun-if-changed=MANIFEST.sha256.json");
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

    // The archive is ~64 MiB of text (~3.2 MiB at level 19, ~3.7 MiB at 12,
    // ~5.0 MiB at 3). Level 19 took 6.4 s single-threaded locally vs 0.25 s
    // at 12 and 0.03 s at 3, so reserve 19 for optimized wasm builds where
    // transfer size dominates, use 12 for optimized native builds, and 3 for
    // dev/test builds. `ID` hashes the uncompressed archive, so the level
    // never changes the archive identity or extracted bytes.
    let level = if std::env::var("PROFILE").as_deref() == Ok("release") {
        if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("wasm") {
            19
        } else {
            12
        }
    } else {
        3
    };
    let compressed = zstd::bulk::compress(&packed, level).expect("zstd compress the spec archive");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("specs.zst");
    std::fs::write(&out, compressed).expect("write the spec archive");
    let read = |name: &str| {
        std::fs::read_to_string(root.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
    };
    let imported = imported_processors(&read("MANIFEST.sha256.json"));
    assert!(
        !imported.is_empty(),
        "no Unlace processor in MANIFEST.sha256.json"
    );
    let languages: Vec<(String, String, String)> =
        language_entries(&read("ghidra_language_manifest.json"))
            .into_iter()
            .filter(|(_, processor, _)| imported.contains(processor))
            .collect();
    let mut generated = String::from("/// Generated by build.rs from `MANIFEST.sha256.json`.\n");
    generated.push_str("pub const IMPORTED_PROCESSORS: &[&str] = &[\n");
    for processor in &imported {
        generated.push_str(&format!("    {processor:?},\n"));
    }
    generated.push_str("];\n\n/// Generated by build.rs from `ghidra_language_manifest.json`.\n");
    generated.push_str("const IMPORTED_LANGUAGES: &[(&str, &str, &str)] = &[\n");
    for (id, processor, entry_id) in &languages {
        generated.push_str(&format!("    ({id:?}, {processor:?}, {entry_id:?}),\n"));
    }
    generated.push_str("];\n");
    let imported_out =
        PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("imported.rs");
    std::fs::write(&imported_out, generated).expect("write imported.rs");

    println!("cargo::rustc-env=FISSION_SLEIGH_SPECS_ID={}", &id[..32]);
    println!("cargo::rustc-env=FISSION_SLEIGH_SPECS_LEN={}", packed.len());
}
