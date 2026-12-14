//! Lower-layer midend substrate crates (`fission-midend-core`,
//! `fission-cspec`) must remain independent of higher
//! decompiler, analysis, runtime, and CLI layers (ADR 0012 / #2193).
//! The `fission-pcode-ir` leaf rule is covered elsewhere.
//!
//! Read directly from workspace `Cargo.toml` manifests (normal, build, and
//! target dependencies; dev-dependencies excluded) so the check is a pure
//! function of the source tree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Lower-layer substrate crates whose dependency cones must stay small.
const SUBSTRATE_CRATES: &[&str] = &["fission-cspec", "fission-midend-core"];

/// Higher-layer crates that substrate crates must never reach.
const FORBIDDEN_HIGHER_LAYERS: &[&str] = &[
    "fission-cli",
    "fission-decompiler",
    "fission-dir",
    "fission-dynamic",
    "fission-emulator",
    "fission-fuzz",
    "fission-mcp",
    "fission-pcode",
    "fission-static",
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
                || (table.starts_with("target.")
                    && (table.ends_with(".dependencies")
                        || table.ends_with(".build-dependencies")));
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
fn substrate_crates_do_not_reach_higher_layers() {
    let graph = workspace_graph();
    for &crate_name in SUBSTRATE_CRATES {
        assert!(
            graph.contains_key(crate_name),
            "expected workspace crate `{crate_name}` to exist"
        );
        let reached = reachable(&graph, crate_name);
        let forbidden: Vec<_> = reached
            .iter()
            .filter(|dep| FORBIDDEN_HIGHER_LAYERS.contains(&dep.as_str()))
            .collect();
        assert!(
            forbidden.is_empty(),
            "{crate_name} must not reach higher-layer crates: {forbidden:?}"
        );
    }
}

#[test]
fn manifest_parser_reads_target_build_dependencies_and_skips_dev() {
    let manifest = r#"
[dependencies]
a = { path = "../a" }
[target.'cfg(unix)'.dependencies]
b = { path = "../b" }
[target.'cfg(unix)'.build-dependencies]
c = { path = "../c" }
[build-dependencies]
d = { path = "../d" }
[dev-dependencies]
e = { path = "../e" }
[target.'cfg(unix)'.dev-dependencies]
f = { path = "../f" }
"#;
    let deps: Vec<_> = path_dependencies(manifest).into_iter().collect();
    assert_eq!(deps, ["a", "b", "c", "d"]);
}
