//! xz payloads. Fixtures and the commands that made them are in
//! `tests/fixtures/xz/README.md`; the oracle for the bytes is the original.

use fission_loader::loader::containers::{
    ContainerFormat, detect_container,
    members::{container_members, extract_container_member, has_members, read_container_member},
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

fn payload(name: &str) -> Vec<u8> {
    let (_, bytes) = read_container_member(&fixture(name), ContainerFormat::Xz, "stem.xz", "stem")
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    bytes
}

#[test]
fn an_xz_file_has_one_member_named_by_the_stem() {
    let xz = fixture("xz/riscv_crc64.xz");
    assert_eq!(detect_container(&xz).unwrap(), Some(ContainerFormat::Xz));
    assert!(has_members(ContainerFormat::Xz));
    let members = container_members(&xz, ContainerFormat::Xz, "libx.so.xz").unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].name, "libx.so");
    assert_eq!(members[0].size, 3040);
    assert_eq!(members[0].kind.label(), "object");
}

#[test]
fn every_integrity_check_and_a_multi_block_file_expand_to_the_original() {
    let so = fixture("plt/plt_riscv64.so");
    for check in ["crc32", "crc64", "sha256", "none"] {
        assert_eq!(payload(&format!("xz/riscv_{check}.xz")), so, "{check}");
    }
    assert_eq!(payload("xz/elf64_blocks.xz"), fixture("upx/elf64_static"));
}

#[test]
fn the_x86_branch_filter_is_undone() {
    // Calls and jumps in a real x86-64 executable were turned into absolute
    // addresses by `xz --x86`; the original comes back only if every one is
    // converted back.
    assert_eq!(payload("xz/elf64_x86bcj.xz"), fixture("upx/elf64_static"));
}

#[test]
fn uncompressed_lzma2_chunks_are_copied() {
    // The first chunk's control byte is 0x01: stored, with a dictionary reset.
    let xz = fixture("xz/random_6000.xz");
    assert_eq!(xz[24], 0x01);
    assert_eq!(payload("xz/random_6000.xz"), fixture("xz/random_6000.bin"));
}

#[test]
fn a_block_with_another_branch_filter_is_refused_by_its_id() {
    let err = extract_container_member(
        &fixture("xz/riscv_arm64.xz"),
        ContainerFormat::Xz,
        "stem.xz",
        "stem",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("filter 0xa"), "{err}");
}

#[test]
fn a_damaged_payload_fails_its_check_and_truncation_is_an_error() {
    for check in ["crc32", "crc64", "sha256"] {
        let mut xz = fixture(&format!("xz/riscv_{check}.xz"));
        let mid = xz.len() / 2;
        xz[mid] ^= 0x40;
        assert!(
            extract_container_member(&xz, ContainerFormat::Xz, "s.xz", "s").is_err(),
            "{check}"
        );
    }
    let xz = fixture("xz/elf64_blocks.xz");
    for cut in 0..xz.len() {
        let _ = container_members(&xz[..cut], ContainerFormat::Xz, "s.xz");
        let _ = extract_container_member(&xz[..cut], ContainerFormat::Xz, "s.xz", "s");
    }
    assert!(container_members(&xz[..xz.len() - 1], ContainerFormat::Xz, "s.xz").is_err());
}
