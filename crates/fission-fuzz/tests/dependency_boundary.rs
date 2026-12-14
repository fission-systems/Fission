//! fission-fuzz is on the dynamic side of the workspace
//! (docs/proposals/2026-12-04-fission-fuzz.md, "Boundaries"): it depends
//! directly only on the emulator and the crates under it, and reaches no
//! decompiler or static-analysis crate at all. The static side reaches it only through
//! artifacts (a corpus directory, a report, a dictionary file).
//!
//! Read from the manifests, not from `cargo`: path dependencies in each
//! crate's `[dependencies]`, `[target.*.dependencies]` included and
//! dev-dependencies left out, so the check is a pure function of the tree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What fission-fuzz may name in its own `[dependencies]`.
const DIRECT_ALLOWED: &[&str] = &[
    "fission-emulator",
    "fission-loader",
    "fission-sleigh",
    "fission-solver",
    "fission-ttd",
];

/// The decompiler and static-analysis side. None of these may be reachable
/// by any path. (`fission-static`, `fission-midend-core` and
/// `fission-analysis-db` were reached through fission-emulator until its
/// decode-context rule moved into fission-loader.)
const FORBIDDEN: &[&str] = &[
    "fission-analysis-db",
    "fission-causal",
    "fission-cli",
    "fission-decompiler",
    "fission-dir",
    "fission-midend-core",
    "fission-midend-normalize",
    "fission-midend-prehir",
    "fission-midend-structuring",
    "fission-pcode",
    "fission-quotient",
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
fn fission_fuzz_names_only_dynamic_side_crates() {
    let graph = workspace_graph();
    let direct = &graph["fission-fuzz"];
    let extra: Vec<_> = direct
        .iter()
        .filter(|d| !DIRECT_ALLOWED.contains(&d.as_str()))
        .collect();
    assert!(
        extra.is_empty(),
        "fission-fuzz depends directly on {extra:?}"
    );
}

#[test]
fn fission_fuzz_reaches_no_decompiler_or_static_crate() {
    let graph = workspace_graph();
    let reached = reachable(&graph, "fission-fuzz");
    let forbidden: Vec<_> = reached
        .iter()
        .filter(|d| FORBIDDEN.contains(&d.as_str()))
        .collect();
    assert!(forbidden.is_empty(), "fission-fuzz reaches {forbidden:?}");
}

#[test]
fn the_manifest_reader_sees_target_tables_and_skips_dev_dependencies() {
    let deps = path_dependencies(
        "[dependencies]\na = { path = \"../a\" }\nserde = \"1\"\n\
         [dev-dependencies]\nb = { path = \"../b\" }\n\
         [target.'cfg(unix)'.dependencies]\nc = { path = \"../c\" }\n",
    );
    assert_eq!(deps, BTreeSet::from(["a".to_string(), "c".to_string()]));
}

#[test]
fn dynamic_and_lifting_do_not_reach_the_static_side() {
    let graph = workspace_graph();
    for owner in ["fission-dynamic", "fission-sleigh", "fission-emulator"] {
        let reached = reachable(&graph, owner);
        let forbidden: Vec<_> = reached
            .iter()
            .filter(|d| FORBIDDEN.contains(&d.as_str()))
            .collect();
        assert!(forbidden.is_empty(), "{owner} reaches {forbidden:?}");
    }
}

#[test]
fn canonical_static_owners_do_not_reach_dynamic_consumers() {
    let graph = workspace_graph();
    let dynamic = [
        "fission-cli",
        "fission-dynamic",
        "fission-emulator",
        "fission-fuzz",
        "fission-ttd",
        "fission-wasm",
    ];
    for owner in [
        "fission-pcode-ir",
        "fission-pcode",
        "fission-midend-core",
        "fission-midend-normalize",
        "fission-midend-prehir",
        "fission-midend-structuring",
        "fission-static",
        "fission-decompiler",
    ] {
        let reached = reachable(&graph, owner);
        let forbidden: Vec<_> = reached
            .iter()
            .filter(|d| dynamic.contains(&d.as_str()))
            .collect();
        assert!(forbidden.is_empty(), "{owner} reaches {forbidden:?}");
    }
}

#[test]
fn pcode_ir_is_a_workspace_leaf() {
    let graph = workspace_graph();
    assert!(
        graph["fission-pcode-ir"].is_empty(),
        "pcode-ir must remain independent of workspace implementation crates"
    );
}
