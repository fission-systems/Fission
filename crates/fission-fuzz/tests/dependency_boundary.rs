//! fission-fuzz is on the dynamic side of the workspace
//! (docs/proposals/2026-12-04-fission-fuzz.md, "Boundaries"): it depends
//! directly only on the emulator and the crates under it, and reaches no
//! decompiler crate at all. The static side reaches it only through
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

/// Static-side crates reached today only because fission-emulator depends on
/// fission-static, for one function (`decode_context_for_address`, the
/// ARM/Thumb decode context of an address). A ratchet: entries may be
/// removed, never added.
const KNOWN_STATIC_LEAK: &[&str] = &[
    "fission-analysis-db",
    "fission-cspec",
    "fission-midend-core",
    "fission-static",
];

/// The decompiler side. None of these may be reachable by any path.
const FORBIDDEN: &[&str] = &[
    "fission-causal",
    "fission-cli",
    "fission-decompiler",
    "fission-dir",
    "fission-midend-normalize",
    "fission-midend-prehir",
    "fission-midend-structuring",
    "fission-pcode",
    "fission-quotient",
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
fn fission_fuzz_reaches_no_decompiler_crate() {
    let graph = workspace_graph();
    let reached = reachable(&graph, "fission-fuzz");
    let forbidden: Vec<_> = reached
        .iter()
        .filter(|d| FORBIDDEN.contains(&d.as_str()))
        .collect();
    assert!(forbidden.is_empty(), "fission-fuzz reaches {forbidden:?}");
}

/// The static-side crates it reaches all come through fission-emulator's
/// dependency on fission-static, and are no more than the known list. When
/// that dependency goes, this list empties and the test says to shrink it.
#[test]
fn the_static_side_crates_reached_are_only_the_known_leak() {
    let graph = workspace_graph();
    let reached = reachable(&graph, "fission-fuzz");
    let mut without_static = graph.clone();
    for deps in without_static.values_mut() {
        deps.remove("fission-static");
    }
    let without = reachable(&without_static, "fission-fuzz");
    let leak: BTreeSet<_> = reached.difference(&without).cloned().collect();
    let known: BTreeSet<_> = KNOWN_STATIC_LEAK.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        leak, known,
        "the crates reached only through fission-static changed; \
         update KNOWN_STATIC_LEAK only by removing entries"
    );
    assert!(
        KNOWN_STATIC_LEAK.iter().all(|c| !without.contains(*c)),
        "a known-leak crate is now reached another way"
    );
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
