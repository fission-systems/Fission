//! A malformed GBA ROM must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gba/hello.gba");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.gba".to_string());
}

/// The header (logo and fixed byte included) and the entry/code words.
fn gba_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0xc0).step_by(4).map(|at| (at, 4)).collect();
    sites.push((0xb2, 1));
    sites.push((0xc0, 4));
    sites.push((0xc4, 4));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_gba_headers_never_panic() {
    let base = fixture();
    let sites = gba_mutation_sites();
    assert!(sites.len() >= 50, "found only {} sites", sites.len());
    assert_clean("gba", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_gba_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.gba".to_string()).expect("GBA loads");
    assert_eq!(binary.format, "GBA ROM");
    assert_eq!(binary.entry_point, 0x0800_0000);
    assert_eq!(binary.sections.len(), 1);
}
