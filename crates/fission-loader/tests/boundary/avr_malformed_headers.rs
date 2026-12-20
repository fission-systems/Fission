//! A malformed AVR image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/avr/hello.avr");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.avr".to_string());
}

/// The four vector words, the code words, and the image-size boundary words.
fn avr_mutation_sites() -> Vec<(usize, usize)> {
    vec![
        (0, 1),
        (0, 2),
        (1, 1),
        (2, 2),
        (3, 1),
        (4, 2),
        (6, 2),
        (0x20, 2),
        (0x22, 2),
    ]
}

#[test]
fn mutated_avr_headers_never_panic() {
    let base = fixture();
    let sites = avr_mutation_sites();
    assert!(sites.len() >= 9, "found only {} sites", sites.len());
    assert_clean("avr", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_avr_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello.avr".to_string()).expect("AVR loads");
    assert_eq!(binary.format, "AVR ROM");
    assert_eq!(binary.entry_point, 0x20);
    assert_eq!(binary.sections.len(), 1);
}
