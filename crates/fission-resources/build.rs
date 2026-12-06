//! Generates the table of files under `data/`, each compiled in with
//! `include_bytes!`. Sorted by path so lookup can binary-search and so the
//! binary does not depend on the order the filesystem lists entries in.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(root, &path, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .expect("under data/")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8 resource path"))
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, path));
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let data = manifest.join("data");
    println!("cargo::rerun-if-changed=data");
    let mut files = Vec::new();
    collect(&data, &data, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut table = String::from("static FILES: &[(&str, &[u8])] = &[\n");
    for (rel, _) in &files {
        writeln!(
            table,
            "    ({rel:?}, include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data/\", {rel:?}))),"
        )
        .expect("write to String");
    }
    table.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("files.rs");
    std::fs::write(out, table).expect("write generated table");
}
