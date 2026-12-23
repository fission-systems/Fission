//! A malformed PSX EXE image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/psxexe/hello.psx");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.psx".to_string());
}

/// The magic, every header word the loader may read, and the three code words.
fn psx_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites = vec![(0, 4), (4, 4)];
    for at in (0x10..0x4c).step_by(4) {
        sites.push((at, 4));
    }
    for at in (0x800..0x80c).step_by(4) {
        sites.push((at, 4));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_psx_headers_never_panic() {
    let base = fixture();
    let sites = psx_mutation_sites();
    assert!(sites.len() >= 20, "found only {} sites", sites.len());
    assert_clean("psxexe", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_psx_fixture_loads() {
    let binary =
        LoadedBinary::from_bytes(fixture(), "hello.psx".to_string()).expect("PSX EXE loads");
    assert_eq!(binary.format, "PSX EXE");
    assert_eq!(binary.entry_point, 0x8001_0000);
    assert_eq!(binary.sections.len(), 1);
}
