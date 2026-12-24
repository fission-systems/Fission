//! Summarize configured signature corpora via [`fission_core::resources::ResourceProvider`].

use super::model::IdentityResourceSummary;
use fission_core::path_config::PathConfig;
use fission_core::resources::ResourceProvider;
use std::path::PathBuf;

const MAX_PATTERN_JSON_REPORTED: usize = 10_000;

#[must_use]
pub(super) fn summarize_identity_resources() -> IdentityResourceSummary {
    use std::sync::OnceLock;
    static CACHED_SUMMARY: OnceLock<IdentityResourceSummary> = OnceLock::new();
    CACHED_SUMMARY
        .get_or_init(|| summarize_identity_resources_for(ResourceProvider::global().paths()))
        .clone()
}

#[must_use]
pub(super) fn summarize_identity_resources_for(paths: &PathConfig) -> IdentityResourceSummary {
    // Files a bundle provides, else the copies compiled into the binary.
    let resources = ResourceProvider::from_paths(paths.clone());
    // The bundle's `patterns/`, else the copy compiled into the binary.
    let patterns_present = resources.patterns_source().is_some();
    let pattern_json_count = patterns_present.then(|| {
        resources
            .pattern_json_files()
            .len()
            .min(MAX_PATTERN_JSON_REPORTED)
    });

    let win_typeinfo_present = win_api_signatures_path(paths).is_some()
        || resources
            .signature_file("typeinfo/win32/win_api_signatures.fpk")
            .is_some();

    IdentityResourceSummary {
        patterns_present,
        pattern_json_count,
        win_typeinfo_present,
    }
}

fn win_api_signatures_path(paths: &PathConfig) -> Option<PathBuf> {
    paths.get_win_api_signatures_path()
}
