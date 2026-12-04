//! Embed the resource files the module reads at run time.
//!
//! A wasm module has no resource directory to resolve, so the files the
//! loader, the SLEIGH frontend and the emulator read are compiled in and
//! served from memory (`fission_core::resource_fs`). The selection is what a
//! run reads, found by running the module with nothing on disk and listing
//! what it asked for:
//!
//! * SLEIGH specs: the language manifest, every `.ldefs` (the language index
//!   scans them all), and for each embedded processor its whole language
//!   directory and its compiled `.sla` files.
//! * Ghidra data: every `.opinion` (the load-spec index scans them all), the
//!   no-return lists and constraints, and the import hint files.
//!
//! `FISSION_WASM_PROCESSORS` (comma separated, default `x86`) picks the
//! processors; `FISSION_SLEIGH_SPEC_DIR` and `FISSION_GHIDRA_DATA_DIR` point
//! at other resource trees, as they do for the CLI.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let utils = manifest_dir.join("../../utils");
    let specs_root = env::var_os("FISSION_SLEIGH_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| utils.join("sleigh-specs"));
    let ghidra_root = env::var_os("FISSION_GHIDRA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| utils.join("ghidra-data"));
    let processors: Vec<String> = env::var("FISSION_WASM_PROCESSORS")
        .unwrap_or_else(|_| "x86".to_string())
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    for var in [
        "FISSION_WASM_PROCESSORS",
        "FISSION_SLEIGH_SPEC_DIR",
        "FISSION_GHIDRA_DATA_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let mut specs = Vec::new();
    specs.push(PathBuf::from("ghidra_language_manifest.json"));
    for file in walk(&specs_root.join("languages")) {
        let relative = file.strip_prefix(&specs_root).unwrap().to_path_buf();
        let processor = relative.components().nth(1).map(|c| c.as_os_str());
        let embedded_processor =
            processor.is_some_and(|p| processors.iter().any(|want| p == want.as_str()));
        if embedded_processor || has_extension(&file, "ldefs") {
            specs.push(relative);
        }
    }
    for processor in &processors {
        for file in walk(&specs_root.join("compiled").join(processor)) {
            if has_extension(&file, "sla") {
                specs.push(file.strip_prefix(&specs_root).unwrap().to_path_buf());
            }
        }
    }

    let base_data = Path::new("Ghidra/Features/Base/data");
    let mut ghidra = Vec::new();
    for file in walk(&ghidra_root) {
        let relative = file.strip_prefix(&ghidra_root).unwrap().to_path_buf();
        let name = relative.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let in_base_data = relative.parent() == Some(base_data);
        let wanted = has_extension(&file, "opinion")
            || (in_base_data
                && (name.ends_with("FunctionsThatDoNotReturn")
                    || name == "noReturnFunctionConstraints.xml"))
            || (relative.starts_with(base_data.join("symbols")) && has_extension(&file, "hints"));
        if wanted {
            ghidra.push(relative);
        }
    }

    let mut out = String::new();
    emit(&mut out, "SLEIGH_SPECS", &specs_root, &specs);
    emit(&mut out, "GHIDRA_DATA", &ghidra_root, &ghidra);
    writeln!(
        out,
        "/// Processors whose language files and `.sla` are embedded.\npub static PROCESSORS: &[&str] = &{processors:?};"
    )
    .unwrap();
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("embedded.rs"), out).unwrap();

    // The CLI renders `decomp` on a worker thread with a 32 MiB stack; a
    // wasm module renders on its one thread, whose stack is 1 MiB unless the
    // module says otherwise. Give it the stack the CLI gives a render.
    if env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("wasm") {
        println!(
            "cargo:rustc-link-arg-cdylib=-zstack-size={}",
            32 * 1024 * 1024
        );
    }
}

fn emit(out: &mut String, name: &str, root: &Path, files: &[PathBuf]) {
    let mut files = files.to_vec();
    files.sort();
    files.dedup();
    writeln!(out, "pub static {name}: &[(&str, &[u8])] = &[").unwrap();
    for relative in &files {
        let absolute = root.join(relative);
        let absolute = absolute
            .canonicalize()
            .unwrap_or_else(|e| panic!("embedded resource {}: {e}", absolute.display()));
        println!("cargo:rerun-if-changed={}", absolute.display());
        let key = relative.to_string_lossy().replace('\\', "/");
        writeln!(
            out,
            "    ({key:?}, include_bytes!({:?})),",
            absolute.display().to_string()
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
}

/// Every regular file under `root`, skipping hidden and AppleDouble entries.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
        {
            continue;
        }
        if path.is_dir() {
            files.extend(walk(&path));
        } else if path.is_file() {
            files.push(path);
        }
    }
    files
}

fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some(extension)
}
