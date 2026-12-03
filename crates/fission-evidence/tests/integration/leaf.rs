//! ADR 0020: every engine may depend on this crate, so it depends on no
//! crate that could depend on an engine. The one workspace edge allowed is
//! `fission-util`, which itself has none (ADR 0020 amendment, 2026-12-02).

fn workspace_edges(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .filter(|line| line.trim_start().starts_with("fission-") || line.contains("path = \"../"))
        .collect()
}

#[test]
fn the_contract_crate_depends_only_on_the_leaf_util_crate() {
    let edges = workspace_edges(include_str!("../../Cargo.toml"));
    assert_eq!(edges, vec!["fission-util = { path = \"../fission-util\" }"]);
}

#[test]
fn the_util_crate_has_no_workspace_dependency() {
    let util = include_str!("../../../fission-util/Cargo.toml");
    let edges: Vec<&str> = workspace_edges(util)
        .into_iter()
        .filter(|line| !line.trim_start().starts_with("name = "))
        .collect();
    assert_eq!(edges, Vec::<&str>::new());
}
