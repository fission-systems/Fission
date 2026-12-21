//! A malformed NSO image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/nso/hello.nso");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.nso".to_string());
}

/// Every little-endian header word (including hashes) and the stored payload.
fn nso_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0x100).step_by(4).map(|at| (at, 4)).collect();
    for at in [0x100, 0x104, 0x108, 0x10c] {
        sites.push((at, 4));
    }
    sites.push((0x110, 1));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_nso_headers_never_panic() {
    let base = fixture();
    let sites = nso_mutation_sites();
    assert!(sites.len() >= 65, "found only {} sites", sites.len());
    assert_clean("nso", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_nso_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.nso".to_string()).expect("NSO loads");
    assert_eq!(binary.format, "NSO");
    assert_eq!(binary.entry_point, 0x0800_0000);
    assert_eq!(binary.sections.len(), 4);
}
