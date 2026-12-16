//! Compound file streams. `tests/fixtures/cfb/t.msi` is made by `msibuild`
//! (see its README); `msiinfo extract` writes the same bytes as the originals.

use fission_loader::loader::containers::{
    ContainerFormat, detect_container,
    members::{container_members, extract_container_member, has_members},
};
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .expect("read fixture")
}

#[test]
fn a_compound_file_lists_every_stream_with_what_it_is() {
    let msi = fixture("cfb/t.msi");
    assert_eq!(
        detect_container(&msi).unwrap(),
        Some(ContainerFormat::CompoundDocument)
    );
    assert!(has_members(ContainerFormat::CompoundDocument));
    let members = container_members(&msi, ContainerFormat::CompoundDocument, "x").unwrap();
    // `msiinfo streams`: three user streams, plus the database's own.
    let mut sizes: Vec<(usize, &str)> = members.iter().map(|m| (m.size, m.kind.label())).collect();
    sizes.sort();
    assert_eq!(
        sizes,
        vec![
            (0, "other"),
            (0, "other"),
            (28, "other"),
            (200, "other"),
            (332, "other"),
            (3040, "object"),
            (21176, "object"),
        ]
    );
    assert!(members.iter().any(|m| m.name == "\u{5}SummaryInformation"));
}

#[test]
fn fat_and_mini_streams_come_out_byte_for_byte() {
    let msi = fixture("cfb/t.msi");
    let members = container_members(&msi, ContainerFormat::CompoundDocument, "x").unwrap();
    for (size, original) in [
        (21176, "upx/elf64_static"),  // in the FAT
        (3040, "plt/plt_riscv64.so"), // in the mini stream
    ] {
        let member = members.iter().find(|m| m.size == size).unwrap();
        let (_, bytes) =
            extract_container_member(&msi, ContainerFormat::CompoundDocument, "x", &member.name)
                .unwrap();
        assert_eq!(bytes, fixture(original), "{size}");
    }
}

#[test]
fn a_damaged_or_truncated_compound_file_is_an_error_not_a_panic() {
    let msi = fixture("cfb/t.msi");
    for cut in (0..msi.len()).step_by(37) {
        if let Ok(members) = container_members(&msi[..cut], ContainerFormat::CompoundDocument, "x")
        {
            for m in members {
                let _ = extract_container_member(
                    &msi[..cut],
                    ContainerFormat::CompoundDocument,
                    "x",
                    &m.name,
                );
            }
        }
    }
    // A FAT entry that points back at its own sector: the chain loops.
    let mut looped = msi.clone();
    let fat_sector = u32::from_le_bytes(looped[0x4c..0x50].try_into().unwrap()) as usize;
    let fat = (fat_sector + 1) * 512;
    let dir_sector = u32::from_le_bytes(looped[0x30..0x34].try_into().unwrap()) as usize;
    looped[fat + 4 * dir_sector..fat + 4 * dir_sector + 4]
        .copy_from_slice(&(dir_sector as u32).to_le_bytes());
    assert!(container_members(&looped, ContainerFormat::CompoundDocument, "x").is_err());
}
