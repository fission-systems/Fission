//! A malformed CGC image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/cgc/hello.cgc");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.cgc".to_string());
}

/// The ELF32 header words, the class/data bytes, the one program header and the
/// code words.
fn cgc_mutation_sites() -> Vec<(usize, usize)> {
    let mut sites = vec![
        (0, 4),
        (4, 1),
        (5, 1),
        (6, 1),
        (7, 1),
        (8, 4),
        (12, 4),
        (16, 2),
        (18, 2),
        (20, 4),
        (24, 4),
        (28, 4),
        (32, 4),
        (36, 4),
        (40, 2),
        (42, 2),
        (44, 2),
        (46, 2),
        (48, 2),
        (50, 2),
    ];
    for at in (52..84).step_by(4) {
        sites.push((at, 4));
    }
    sites.push((0x100, 4));
    sites.push((0x104, 2));
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_cgc_headers_never_panic() {
    let base = fixture();
    let sites = cgc_mutation_sites();
    assert!(sites.len() >= 30, "found only {} sites", sites.len());
    assert_clean("cgc", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_cgc_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.cgc".to_string()).expect("CGC loads");
    assert_eq!(binary.format, "CGC");
    assert_eq!(binary.entry_point, 0x0804_8000);
    assert_eq!(binary.sections.len(), 1);
}
