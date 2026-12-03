//! The packing fact reaches the canonical snapshot for packed, unpacked and
//! plain inputs. Fixtures belong to `fission-loader` and are only read.

use std::path::PathBuf;

use fission_analysis_db::{FactConfidence, PackingVerdict, ProgramSnapshot};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::unpack_static;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/tests/fixtures/upx")
        .join(name)
}

#[test]
fn packed_input_is_a_proven_upx_fact() {
    let binary = LoadedBinary::from_file(fixture("pe64.nrv2e.upx.exe")).unwrap();
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid snapshot");
    let fact = snapshot
        .binary()
        .packing
        .clone()
        .map(|b| *b)
        .expect("packing fact");
    assert_eq!(fact.verdict, PackingVerdict::Packed);
    assert_eq!(fact.packer.as_deref(), Some("UPX"));
    assert_eq!(fact.method.as_deref(), Some("nrv2e"));
    assert!(fact.static_unpack_supported);
    assert!(
        fact.signals.iter().any(|s| s == "stub_signature"),
        "{:?}",
        fact.signals
    );
    assert_eq!(fact.provenance.confidence, FactConfidence::Proven);
    assert!(fact.unpacked_from.is_none());
}

#[test]
fn unpacked_image_records_its_origin() {
    let packed = std::fs::read(fixture("elf64_static.lzma.upx")).unwrap();
    let derived = unpack_static(&packed).unwrap().expect("UPX");
    let binary = LoadedBinary::from_derived_image(derived, "elf64_static.lzma.upx".into()).unwrap();
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid snapshot");
    let fact = snapshot
        .binary()
        .packing
        .clone()
        .map(|b| *b)
        .expect("packing fact");
    assert_eq!(fact.verdict, PackingVerdict::NotPacked);
    let origin = fact.unpacked_from.expect("origin recorded");
    assert_eq!(origin.packer, "UPX");
    assert_eq!(origin.method, "lzma");
    assert_eq!(origin.packed_size, packed.len() as u64);
    assert_eq!(
        origin.packed_hash.len(),
        64,
        "BLAKE3 hex digest of the packed input"
    );
    assert_ne!(
        origin.packed_hash,
        snapshot.binary().content_hash,
        "derived bytes differ"
    );
}

#[test]
fn plain_input_is_not_packed_and_round_trips() {
    let binary = LoadedBinary::from_file(fixture("elf32_static")).unwrap();
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid snapshot");
    let fact = snapshot
        .binary()
        .packing
        .clone()
        .map(|b| *b)
        .expect("packing fact");
    assert_eq!(fact.verdict, PackingVerdict::NotPacked);
    assert!(fact.packer.is_none());
    let json = serde_json::to_string(&snapshot).unwrap();
    let back: ProgramSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(back.binary().packing, snapshot.binary().packing);
}
