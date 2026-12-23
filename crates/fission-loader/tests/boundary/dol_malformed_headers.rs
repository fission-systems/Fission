//! A malformed DOL image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/dol/hello.dol");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.dol".to_string());
}

/// Every big-endian header word (section tables, BSS, entry) and the code words.
fn dol_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0xe4).step_by(4).map(|at| (at, 4)).collect();
    sites.push((0x100, 4));
    sites.push((0x104, 4));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_dol_headers_never_panic() {
    let base = fixture();
    let sites = dol_mutation_sites();
    assert!(sites.len() >= 58, "found only {} sites", sites.len());
    assert_clean("dol", &sweep(&base, &sites, true, load));
}

#[test]
fn unmutated_dol_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.dol".to_string()).expect("DOL loads");
    assert_eq!(binary.format, "DOL");
    assert_eq!(binary.entry_point, 0x8000_3100);
    assert_eq!(binary.sections.len(), 1);
}
