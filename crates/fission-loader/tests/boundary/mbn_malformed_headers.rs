//! A malformed MBN image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::pipeline::ExplicitLanguage;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn language() -> ExplicitLanguage {
    ExplicitLanguage {
        language_id: "ARM:LE:32:v7".to_string(),
        architecture: ArchitectureDescriptor::new(
            "ARM",
            "little",
            32,
            "v7",
            Some("test".to_string()),
            "test-language",
        ),
        source: "test-explicit-language".to_string(),
    }
}

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mbn/hello.mbn");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes_with_language(data, "mutated.mbn".to_string(), &language());
}

#[test]
fn mutated_mbn_headers_never_panic() {
    let base = fixture();
    let mut sites: Vec<(usize, usize)> = (0..40).step_by(4).map(|at| (at, 4)).collect();
    for at in [0, 4, 12, 16, 20, 24, 28, 32, 36] {
        sites.push((at, 1));
    }
    sites.push((40, 4));
    sites.push((44, 4));
    sites.push((48, 4));
    sites.sort_unstable();
    sites.dedup();
    assert!(sites.len() >= 22, "found only {} sites", sites.len());
    assert_clean("mbn", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_mbn_fixture_loads() {
    let binary =
        LoadedBinary::from_bytes_with_language(fixture(), "hello.mbn".to_string(), &language())
            .expect("MBN loads");
    assert_eq!(binary.format, "MBN");
    assert_eq!(binary.entry_point, 0x1000);
    assert_eq!(binary.sections.len(), 3);
}
