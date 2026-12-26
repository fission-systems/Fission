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

/// Crates that bind an operating system's debug interface. They belong to
/// `fission-debug-native` (ADR 0041), not to the portable debug layer.
const OS_DEBUGGER_DEPENDENCIES: &[&str] = &["libc", "mach2", "nix", "windows", "windows-sys"];

/// Every dependency name one manifest declares for a build: normal, build and
/// target tables, path or registry.
fn declared_dependencies(crate_name: &str) -> BTreeSet<String> {
    let manifest = std::fs::read_to_string(
        workspace_root()
            .join("crates")
            .join(crate_name)
            .join("Cargo.toml"),
    )
    .unwrap_or_else(|error| panic!("manifest of {crate_name}: {error}"));
    let mut declared = BTreeSet::new();
    let mut in_deps = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let table = line.trim_matches(|c| c == '[' || c == ']');
            in_deps = table == "dependencies"
                || table == "build-dependencies"
                || (table.starts_with("target.") && table.ends_with(".dependencies"));
            continue;
        }
        if in_deps && let Some((name, _)) = line.split_once('=') {
            declared.insert(name.trim().to_string());
        }
    }
    declared
}

#[test]
fn fission_dynamic_declares_no_os_debugger_dependency() {
    let declared = declared_dependencies("fission-dynamic");
    let found: Vec<_> = OS_DEBUGGER_DEPENDENCIES
        .iter()
        .filter(|name| declared.contains(**name))
        .collect();
    assert!(found.is_empty(), "OS debugger dependencies: {found:?}");
}

/// The line of one manifest that declares `dependency`.
fn dependency_line(crate_name: &str, dependency: &str) -> String {
    let manifest = std::fs::read_to_string(
        workspace_root()
            .join("crates")
            .join(crate_name)
            .join("Cargo.toml"),
    )
    .unwrap_or_else(|error| panic!("manifest of {crate_name}: {error}"));
    manifest
        .lines()
        .map(str::trim)
        .find(|line| {
            line.split_once('=')
                .is_some_and(|(name, _)| name.trim() == dependency)
        })
        .unwrap_or_else(|| panic!("{crate_name} does not declare {dependency}"))
        .to_string()
}

/// Only the CLI names the live debuggers, and only behind a feature that a
/// crate embedding the CLI (the wasm module) leaves off.
#[test]
fn only_the_cli_reaches_fission_debug_native() {
    let graph = workspace_graph();
    assert!(
        graph.contains_key("fission-debug-native"),
        "expected workspace crate `fission-debug-native` to exist"
    );
    let dependents: Vec<_> = graph
        .iter()
        .filter(|(_, dependencies)| dependencies.contains("fission-debug-native"))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(dependents, ["fission-cli"]);

    let declared = dependency_line("fission-cli", "fission-debug-native");
    assert!(declared.contains("optional = true"), "{declared}");

    for (name, dependencies) in &graph {
        if !dependencies.contains("fission-cli") {
            continue;
        }
        let embedded = dependency_line(name, "fission-cli");
        assert!(
            embedded.contains("default-features = false") && !embedded.contains("debugger"),
            "{name} builds the live debugger: {embedded}"
        );
    }
}
