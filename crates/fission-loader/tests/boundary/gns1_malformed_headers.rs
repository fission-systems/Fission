//! A malformed GNS1 image must be refused or loaded, never panicked on.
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
        language_id: "ARC:LE:32:ARCompact".to_string(),
        architecture: ArchitectureDescriptor::new(
            "ARC",
            "little",
            32,
            "ARCompact",
            Some("test".to_string()),
            "test-language",
        ),
        source: "test-explicit-language".to_string(),
    }
}

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gns1/hello.gns1");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes_with_language(data, "mutated.gns1".to_string(), &language());
}

#[test]
fn mutated_gns1_headers_never_panic() {
    let base = fixture();
    let mut sites: Vec<(usize, usize)> = (0..0x24).step_by(4).map(|at| (at, 4)).collect();
    for at in [0x24, 0x28, 0x30, 0x60, 0x64] {
        sites.push((at, 1));
    }
    sites.push((0x64, 4));
    sites.push((0xa4, 4));
    sites.sort_unstable();
    sites.dedup();
    assert!(sites.len() >= 15, "found only {} sites", sites.len());
    assert_clean("gns1", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_gns1_fixture_loads() {
    let binary =
        LoadedBinary::from_bytes_with_language(fixture(), "hello.gns1".to_string(), &language())
            .expect("GNS1 loads");
    assert_eq!(binary.format, "GNS1");
    assert_eq!(binary.entry_point, 0x1000_0000);
    assert_eq!(binary.sections.len(), 2);
}
