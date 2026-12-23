//! A malformed a.out image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/aout/hello.out");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.out".to_string());
}

/// Every little-endian header word and the text words.
fn aout_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..32).step_by(4).map(|at| (at, 4)).collect();
    sites.push((0x20, 4));
    sites.push((0x24, 4));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_aout_headers_never_panic() {
    let base = fixture();
    let sites = aout_mutation_sites();
    assert!(sites.len() >= 10, "found only {} sites", sites.len());
    assert_clean("aout", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_aout_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.out".to_string()).expect("a.out loads");
    assert_eq!(binary.format, "Unix a.out");
    assert_eq!(binary.entry_point, 4);
    assert_eq!(binary.sections.len(), 1);
}
