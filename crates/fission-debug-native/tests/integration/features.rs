//! The sources name only features that exist. A `cfg` on a feature no manifest
//! declares compiles its item out on the one host that parses the file -- unit
//! tests included -- and nothing fails on the hosts that never parse it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn crate_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name)
}

/// The names in the `[features]` table of one crate's manifest.
fn declared_features(crate_name: &str) -> BTreeSet<String> {
    let manifest = std::fs::read_to_string(crate_dir(crate_name).join("Cargo.toml"))
        .unwrap_or_else(|error| panic!("manifest of {crate_name}: {error}"));
    manifest
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "[features]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(feature, _)| feature.trim().to_string())
        .collect()
}

pub(crate) fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// Every Rust file of this crate but this one, with its text.
fn sources() -> Vec<(PathBuf, String)> {
    let root = crate_dir("fission-debug-native");
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches", "examples"] {
        rust_files(&root.join(dir), &mut files);
    }
    assert!(files.len() > 10, "the walk found too little: {files:?}");
    files
        .into_iter()
        .filter(|path| !path.ends_with("integration/features.rs"))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("source file");
            (path, text)
        })
        .collect()
}

#[test]
fn every_feature_a_cfg_names_is_declared() {
    let declared = declared_features("fission-debug-native");
    let mut unknown = Vec::new();
    for (path, text) in sources() {
        for rest in text.split("feature = \"").skip(1) {
            let feature = rest.split('"').next().unwrap_or_default();
            if !declared.contains(feature) {
                unknown.push(format!("{}: {feature}", path.display()));
            }
        }
    }
    assert!(unknown.is_empty(), "undeclared features: {unknown:#?}");
}

#[test]
fn every_feature_a_message_tells_the_user_to_enable_exists() {
    let mut unknown = Vec::new();
    for (path, text) in sources() {
        for rest in text.split("--features ").skip(1) {
            let named: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "-_/".contains(*c))
                .collect();
            if let Some((package, feature)) = named.split_once('/')
                && !declared_features(package).contains(feature)
            {
                unknown.push(format!("{}: {named}", path.display()));
            }
        }
    }
    assert!(unknown.is_empty(), "no such feature: {unknown:#?}");
}
