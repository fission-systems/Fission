//! A malformed MCLF image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mclf/hello.mclf");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.mclf".to_string());
}

/// The little-endian header words, the Thumb code words and the data words.
fn mclf_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0x48).step_by(4).map(|at| (at, 4)).collect();
    for at in [0x100, 0x104, 0x110, 0x114] {
        sites.push((at, 4));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_mclf_headers_never_panic() {
    let base = fixture();
    let sites = mclf_mutation_sites();
    assert!(sites.len() >= 22, "found only {} sites", sites.len());
    assert_clean("mclf", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_mclf_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.mclf".to_string()).expect("MCLF loads");
    assert_eq!(binary.format, "MCLF");
    assert_eq!(binary.entry_point, 0x0010_0100);
    assert_eq!(binary.sections.len(), 3);
}
