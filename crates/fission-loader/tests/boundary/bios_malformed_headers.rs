//! A malformed BIOS image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/bios/hello.bios");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.bios".to_string());
}

/// The heuristic first bytes, the reset-vector bytes and the file-size end.
fn bios_mutation_sites() -> Vec<(usize, usize)> {
    let ep = 0x10000 - 0x10000 + 0xfff0;
    let mut sites = vec![(0, 1), (0, 4), (1, 1), (2, 1)];
    for at in (ep - 4..ep + 5).step_by(1) {
        sites.push((at, 1));
    }
    sites.push((ep, 2));
    sites.push((ep + 1, 2));
    sites.push((ep + 3, 2));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_bios_headers_never_panic() {
    let base = fixture();
    let sites = bios_mutation_sites();
    assert!(sites.len() >= 12, "found only {} sites", sites.len());
    assert_clean("bios", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_bios_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.bios".to_string()).expect("BIOS loads");
    assert_eq!(binary.format, "BIOS");
    assert_eq!(binary.entry_point, 0xF_FFF0);
    assert_eq!(binary.sections.len(), 1);
}
