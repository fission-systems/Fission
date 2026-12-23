//! A malformed MZ image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_loader::LoadedBinary;
use mutation::{assert_clean, sweep, u16_at};
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mz/hello_mz.exe");
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes(data, "mutated.exe".to_string());
}

/// Every header field the loader reads, the relocation table entry, and the
/// load-module words including the relocation target.
fn mz_mutation_sites(d: &[u8]) -> Vec<(usize, usize)> {
    let mut sites = vec![
        (0x02, 2), // e_cblp
        (0x04, 2), // e_cp
        (0x06, 2), // e_crlc
        (0x08, 2), // e_cparhdr
        (0x0a, 2), // e_minalloc
        (0x0c, 2), // e_maxalloc
        (0x0e, 2), // e_ss
        (0x10, 2), // e_sp
        (0x12, 2), // e_csum
        (0x14, 2), // e_ip
        (0x16, 2), // e_cs
        (0x18, 2), // e_lfarlc
        (0x1a, 2), // e_ovno
        (0x3c, 4), // e_lfanew (wins the PE/NE route check)
    ];
    let relocation_table = u16_at(d, 0x18).unwrap_or(0) as usize;
    sites.extend([(relocation_table, 2), (relocation_table + 2, 2)]);
    for at in (0x40..d.len().min(0x60)).step_by(2) {
        sites.push((at, 2));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

#[test]
fn mutated_mz_headers_never_panic() {
    let base = fixture();
    let sites = mz_mutation_sites(&base);
    assert!(sites.len() >= 24, "found only {} sites", sites.len());
    assert_clean("mz", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_mz_fixture_loads() {
    let binary = LoadedBinary::from_bytes(fixture(), "hello_mz.exe".to_string()).expect("MZ loads");
    assert_eq!(binary.format, "MZ");
    assert_eq!(binary.entry_point, 0x1_0000);
    assert_eq!(binary.sections.len(), 1);
    assert_eq!(binary.relocations.len(), 1);
}
