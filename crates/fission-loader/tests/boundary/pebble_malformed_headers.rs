//! A malformed Pebble app image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/pebble/hello.pbapp");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.pbapp".to_string());
}

/// Every little-endian header word and the two Thumb code halfwords.
fn pebble_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0x80).step_by(4).map(|at| (at, 4)).collect();
    sites.push((0x80, 2));
    sites.push((0x82, 2));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_pebble_headers_never_panic() {
    let base = fixture();
    let sites = pebble_mutation_sites();
    assert!(sites.len() >= 34, "found only {} sites", sites.len());
    assert_clean("pebble", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_pebble_fixture_loads() {
    let binary =
        LoadedBinary::from_bytes(fixture(), "hello.pbapp".to_string()).expect("Pebble loads");
    assert_eq!(binary.format, "Pebble App");
    assert_eq!(binary.entry_point, 0x80);
    assert_eq!(binary.sections.len(), 1);
}
