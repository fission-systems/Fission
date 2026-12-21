//! A malformed Game Boy ROM must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gb/hello.gb");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.gb".to_string());
}

/// The entry/code words and the 48-byte Nintendo logo at 0x104.
fn gb_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0x100..0x150).step_by(4).map(|at| (at, 4)).collect();
    sites.push((0x100, 1));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_gb_headers_never_panic() {
    let base = fixture();
    let sites = gb_mutation_sites();
    assert!(sites.len() >= 20, "found only {} sites", sites.len());
    assert_clean("gb", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_gb_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.gb".to_string()).expect("GB loads");
    assert_eq!(binary.format, "GB ROM");
    assert_eq!(binary.entry_point, 0x100);
    assert_eq!(binary.sections.len(), 1);
}
