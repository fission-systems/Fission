//! A malformed NRO image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/nro/hello.nro");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.nro".to_string());
}

/// Every little-endian header word, the code words, and rodata/data words.
fn nro_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites: Vec<(usize, usize)> = (0..0x80).step_by(4).map(|at| (at, 4)).collect();
    for at in [0x80, 0x84, 0x88, 0x8c] {
        sites.push((at, 4));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_nro_headers_never_panic() {
    let base = fixture();
    let sites = nro_mutation_sites();
    assert!(sites.len() >= 32, "found only {} sites", sites.len());
    assert_clean("nro", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_nro_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.nro".to_string()).expect("NRO loads");
    assert_eq!(binary.format, "NRO");
    assert_eq!(binary.entry_point, 0x0800_0000);
    assert_eq!(binary.sections.len(), 4);
}
