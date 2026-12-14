//! Canonical decompiler and midend crates must not depend on `fission-dynamic`
//! (see `crates/fission-dynamic/src/lib.rs`).
//!
//! Read directly from the workspace `Cargo.toml` manifests (normal, build, and
//! target dependencies; dev-dependencies excluded) so the check is a pure
//! function of the source tree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Canonical decompiler, lifting, and midend crates that must never reach
/// `fission-dynamic` through any normal or build dependency path.
const CANONICAL_DECOMPILER_CRATES: &[&str] = &[
    "fission-cspec",
    "fission-decompiler",
    "fission-midend-core",
    "fission-midend-normalize",
    "fission-midend-prehir",
    "fission-midend-structuring",
    "fission-pcode",
    "fission-pcode-ir",
    "fission-sleigh",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/<name> sits two levels under the workspace root")
        .to_path_buf()
}

/// Workspace path dependencies of one manifest, normal and build only.
fn path_dependencies(manifest: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut in_deps = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let table = line.trim_matches(|c| c == '[' || c == ']');
            in_deps = table == "dependencies"
                || table == "build-dependencies"
                || (table.starts_with("target.") && table.ends_with(".dependencies"));
            continue;
        }
        if in_deps
            && let Some((name, value)) = line.split_once('=')
            && value.contains("path")
        {
            deps.insert(name.trim().to_string());
        }
    }
    deps
}

fn workspace_graph() -> BTreeMap<String, BTreeSet<String>> {
    let crates = workspace_root().join("crates");
    std::fs::read_dir(&crates)
        .expect("crates/")
        .filter_map(|entry| {
            let dir = entry.expect("entry").path();
            let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).ok()?;
            let name = dir.file_name()?.to_string_lossy().into_owned();
            Some((name, path_dependencies(&manifest)))
        })
        .collect()
}

fn reachable(graph: &BTreeMap<String, BTreeSet<String>>, from: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![from.to_string()];
    while let Some(name) = stack.pop() {
        for dep in graph.get(&name).into_iter().flatten() {
            if seen.insert(dep.clone()) {
                stack.push(dep.clone());
            }
        }
    }
    seen
}

#[test]
fn canonical_decompiler_crates_do_not_reach_fission_dynamic() {
    let graph = workspace_graph();
    let mut offenders = Vec::new();
    for &crate_name in CANONICAL_DECOMPILER_CRATES {
        assert!(
            graph.contains_key(crate_name),
            "expected workspace crate `{crate_name}` to exist"
        );
        if reachable(&graph, crate_name).contains("fission-dynamic") {
            offenders.push(crate_name);
        }
    }
    assert!(
        offenders.is_empty(),
        "canonical decompiler crates must not depend on fission-dynamic: {offenders:?}"
    );
}
