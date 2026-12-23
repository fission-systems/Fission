//! A malformed MDT descriptor must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mdt/hello.mdt")
}

fn fixture() -> Vec<u8> {
    std::fs::read(fixture_path()).expect("fixture")
}

fn load(data: Vec<u8>) {
    let path = fixture_path().to_string_lossy().into_owned();
    let _ = LoadedBinary::from_bytes(data, path);
}

/// ELF header words, both program headers, and narrow class/order/table fields.
fn mdt_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0x04..0x74).step_by(4).map(|at| (at, 4)).collect();
    for at in [0, 4, 5, 6, 0x2a, 0x2b, 0x2c, 0x2d] {
        sites.push((at, 1));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_mdt_headers_never_panic() {
    let base = fixture();
    let sites = mdt_mutation_sites();
    assert!(sites.len() >= 30, "found only {} sites", sites.len());
    assert_clean("mdt", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_mdt_fixture_loads() {
    let binary = LoadedBinary::from_file(fixture_path()).expect("MDT loads");
    assert_eq!(binary.format, "MDT");
    assert_eq!(binary.entry_point, 0x8000_0000);
    assert_eq!(binary.sections.len(), 2);
}
