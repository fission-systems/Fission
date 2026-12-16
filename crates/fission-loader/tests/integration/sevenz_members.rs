//! 7z members. Fixtures and the commands that made them are in
//! `tests/fixtures/sevenz/README.md`; the oracle for the bytes is the original.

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

fn member(archive: &str, name: &str) -> Vec<u8> {
    read_container_member(&fixture(archive), ContainerFormat::SevenZip, "x", name)
        .unwrap_or_else(|e| panic!("{archive}:{name}: {e}"))
        .1
}

#[test]
fn a_7z_lists_files_with_sizes_and_kinds_but_not_directories() {
    let sz = fixture("sevenz/lzma_solid.7z");
    assert_eq!(
        detect_container(&sz).unwrap(),
        Some(ContainerFormat::SevenZip)
    );
    assert!(has_members(ContainerFormat::SevenZip));
    let members = container_members(&sz, ContainerFormat::SevenZip, "x").unwrap();
    let mut got: Vec<(String, usize, &str)> = members
        .iter()
        .map(|m| (m.name.clone(), m.size, m.kind.label()))
        .collect();
    got.sort();
    // `7z l`: the directory `dir` is not a member; `empty.txt` is.
    assert_eq!(
        got,
        vec![
            ("a.obj".to_string(), 918, "object"),
            ("dir/b.obj".to_string(), 967, "object"),
            ("empty.txt".to_string(), 0, "other"),
            ("n.txt".to_string(), 11, "other"),
            ("r.so".to_string(), 3040, "object"),
        ]
    );
}

#[test]
fn every_method_and_header_form_expands_to_the_originals() {
    for archive in [
        "lzma_solid", // solid folder, packed header
        "lzma2",      // one folder per file
        "copy",
        "deflate",
        "plain_header",
    ] {
        let path = format!("sevenz/{archive}.7z");
        assert_eq!(
            member(&path, "r.so"),
            fixture("plt/plt_riscv64.so"),
            "{archive}"
        );
        assert_eq!(
            member(&path, "a.obj"),
            fixture("coff/reloc_amd64.obj"),
            "{archive}"
        );
        assert_eq!(
            member(&path, "dir/b.obj"),
            fixture("coff/reloc_arm64.obj"),
            "{archive}"
        );
        assert_eq!(member(&path, "n.txt"), b"plain text\n", "{archive}");
        assert_eq!(member(&path, "empty.txt"), b"", "{archive}");
    }
}

#[test]
fn an_executable_behind_the_x86_branch_filter_expands_to_the_original() {
    assert_eq!(
        member("sevenz/bcj.7z", "x.elf"),
        fixture("upx/elf64_static")
    );
    assert_eq!(
        member("sevenz/bcj.7z", "r.so"),
        fixture("plt/plt_riscv64.so")
    );
}

#[test]
fn encrypted_and_unread_methods_are_refused_by_name() {
    let err = extract_container_member(
        &fixture("sevenz/encrypted.7z"),
        ContainerFormat::SevenZip,
        "x",
        "r.so",
    );
    // With names visible the listing works; the member itself is refused.
    assert!(err.unwrap_err().to_string().contains("AES-256"));
    let err = extract_container_member(
        &fixture("sevenz/bzip2.7z"),
        ContainerFormat::SevenZip,
        "x",
        "r.so",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("coder 040202"), "{err}");
}

#[test]
fn a_damaged_or_truncated_archive_is_an_error_not_a_panic() {
    for archive in ["lzma_solid", "copy", "plain_header"] {
        let sz = fixture(&format!("sevenz/{archive}.7z"));
        for cut in (0..sz.len()).step_by(11) {
            if let Ok(members) = container_members(&sz[..cut], ContainerFormat::SevenZip, "x") {
                for m in members {
                    let _ =
                        read_container_member(&sz[..cut], ContainerFormat::SevenZip, "x", &m.name);
                }
            }
        }
    }
    // A flipped byte in the stored (Copy) data fails the member's CRC-32.
    let mut copy = fixture("sevenz/copy.7z");
    copy[32 + 5] ^= 1;
    let mut failures = 0;
    for name in ["r.so", "a.obj", "dir/b.obj", "n.txt"] {
        if read_container_member(&copy, ContainerFormat::SevenZip, "x", name).is_err() {
            failures += 1;
        }
    }
    assert!(failures >= 1);
}
