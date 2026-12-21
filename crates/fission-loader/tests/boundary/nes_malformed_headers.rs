//! A malformed NES image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/nes/hello.nes");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.nes".to_string());
}

/// The iNES header words, the code word and the reset vector.
fn nes_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites = vec![(0, 4), (4, 4), (8, 4), (12, 4), (0x10, 2)];
    sites.push((0x10 + 4, 2));
    let reset = 0x10 + 0x4000 - 4;
    sites.push((reset, 2));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_nes_headers_never_panic() {
    let base = fixture();
    let sites = nes_mutation_sites();
    assert!(sites.len() >= 7, "found only {} sites", sites.len());
    assert_clean("nes", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_nes_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.nes".to_string()).expect("NES loads");
    assert_eq!(binary.format, "NES ROM");
    assert_eq!(binary.entry_point, 0x8000);
    assert_eq!(binary.sections.len(), 2);
}
