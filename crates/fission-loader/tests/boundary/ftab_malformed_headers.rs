//! A malformed FTAB image must be refused or loaded, never panicked on.
//!
//! The sweep is the one `elf_malformed_headers.rs` runs; see
//! `mutation.rs` for what it checks.

use crate::mutation;

use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::pipeline::ExplicitLanguage;
use mutation::{assert_clean, sweep};
use std::path::PathBuf;

fn language() -> ExplicitLanguage {
    ExplicitLanguage {
        language_id: "ARC:LE:32:ARCompact".to_string(),
        architecture: ArchitectureDescriptor::new(
            "ARC",
            "little",
            32,
            "ARCompact",
            Some("test".to_string()),
            "test-language",
        ),
        source: "test-explicit-language".to_string(),
    }
}

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(dir)
        .join(name);
    std::fs::read(path).expect("fixture")
}

fn load(data: Vec<u8>) {
    let _ = LoadedBinary::from_bytes_with_language(data, "mutated.bin".to_string(), &language());
}

#[test]
fn mutated_ftab_headers_never_panic() {
    let base = fixture("ftab", "hello.ftab");
    let mut sites: Vec<(usize, usize)> = (0x20..0x50).step_by(4).map(|at| (at, 4)).collect();
    for at in [0x30, 0x31, 0x32, 0x33, 0x40, 0x44, 0x48, 0x4c] {
        sites.push((at, 1));
    }
    for at in [0x80, 0x84, 0x88, 0x8c, 0xe4, 0x124] {
        sites.push((at, 4));
    }
    sites.sort_unstable();
    sites.dedup();
    assert!(sites.len() >= 24, "found only {} sites", sites.len());
    assert_clean("ftab", &sweep(&base, &sites, false, load));
}

#[test]
fn unmutated_ftab_fixture_loads() {
    let binary = LoadedBinary::from_bytes_with_language(
        fixture("ftab", "hello.ftab"),
        "hello.ftab".to_string(),
        &language(),
    )
    .expect("FTAB loads");
    assert_eq!(binary.format, "FTAB");
    assert_eq!(binary.entry_point, 0x1000_0000);
    assert_eq!(binary.sections.len(), 6);
}
