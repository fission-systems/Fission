//! ZIP and gzip members, through the `ar` member contract. The fixtures are
//! made by `zip` and `gzip` (see `tests/fixtures/containers/README.md`); the
//! oracle for the bytes is `unzip -p` / `gzip -dc`, i.e. the original files.

use fission_loader::loader::containers::{
    ContainerFormat,
    archive::ArchiveMemberKind,
    detect_container,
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
fn a_zip_lists_each_member_with_what_it_is() {
    let zip = fixture("containers/members.zip");
    assert_eq!(
        detect_container(&zip).unwrap(),
        Some(ContainerFormat::ZipArchive)
    );
    assert!(has_members(ContainerFormat::ZipArchive));
    let members = container_members(&zip, ContainerFormat::ZipArchive, "x").unwrap();
    let got: Vec<(&str, usize, &str)> = members
        .iter()
        .map(|m| (m.name.as_str(), m.size, m.kind.label()))
        .collect();
    // `unzip -l`: 918, 9, 967, 3040 bytes; the directory entry has no bytes.
    assert_eq!(
        got,
        vec![
            ("a.obj", 918, "object"),
            ("notes.txt", 9, "other"),
            ("b.obj", 967, "object"),
            ("sub/r.so", 3040, "object"),
        ]
    );
    assert!(matches!(&members[0].kind, ArchiveMemberKind::Object(f) if f == "Coff"));
    assert!(matches!(&members[3].kind, ArchiveMemberKind::Object(f) if f == "Elf"));
}

#[test]
fn a_deflated_and_a_stored_member_come_out_byte_for_byte() {
    let zip = fixture("containers/members.zip");
    // a.obj is deflated, b.obj stored; both are the committed COFF fixtures.
    for (member, original) in [
        ("a.obj", "coff/reloc_amd64.obj"),
        ("b.obj", "coff/reloc_arm64.obj"),
    ] {
        let (found, bytes) =
            extract_container_member(&zip, ContainerFormat::ZipArchive, "x", member).unwrap();
        assert_eq!(found.name, member);
        assert_eq!(bytes, fixture(original), "{member}");
    }
    let (_, so) =
        extract_container_member(&zip, ContainerFormat::ZipArchive, "x", "sub/r.so").unwrap();
    assert_eq!(so, fixture("plt/plt_riscv64.so"));
}

#[test]
fn a_member_that_is_not_an_object_or_is_missing_is_refused_by_name() {
    let zip = fixture("containers/members.zip");
    let text = extract_container_member(&zip, ContainerFormat::ZipArchive, "x", "notes.txt")
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("notes.txt") && text.contains("not an object file"),
        "{text}"
    );
    let missing = extract_container_member(&zip, ContainerFormat::ZipArchive, "x", "nope")
        .unwrap_err()
        .to_string();
    assert!(missing.contains("no member named `nope`"), "{missing}");
}

#[test]
fn a_damaged_member_is_refused_stored_or_deflated() {
    let zip = fixture("containers/members.zip");
    let members = container_members(&zip, ContainerFormat::ZipArchive, "x").unwrap();
    // `a.obj` is deflated, `b.obj` stored; flip a byte inside each one's data.
    for (name, expect_crc) in [("a.obj", false), ("b.obj", true)] {
        let member = members.iter().find(|m| m.name == name).unwrap();
        let mut damaged = zip.clone();
        damaged[member.offset + 40] ^= 0x55;
        let err = extract_container_member(&damaged, ContainerFormat::ZipArchive, "x", name)
            .expect_err("a damaged member must not load")
            .to_string();
        if expect_crc {
            assert!(err.contains("CRC-32"), "{err}");
        }
    }
}

#[test]
fn a_truncated_zip_is_malformed_not_a_panic() {
    let zip = fixture("containers/members.zip");
    for cut in [0, 10, 100, zip.len() / 2, zip.len() - 1] {
        let _ = container_members(&zip[..cut], ContainerFormat::ZipArchive, "x");
    }
    assert!(container_members(&zip[..zip.len() - 30], ContainerFormat::ZipArchive, "x").is_err());
}

#[test]
fn a_gzip_has_one_member_named_by_its_header_or_the_file_stem() {
    let named = fixture("containers/named.obj.gz");
    let members = container_members(&named, ContainerFormat::Gzip, "stem").unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].name, "n.obj"); // `gzip -9 n.obj` stores the name
    assert_eq!(members[0].size, 918);
    assert_eq!(members[0].kind.label(), "object");

    let nameless = fixture("containers/reloc_amd64.obj.gz"); // `gzip -n`
    let members = container_members(&nameless, ContainerFormat::Gzip, "stem.obj").unwrap();
    assert_eq!(members[0].name, "stem.obj");
    let (_, bytes) =
        extract_container_member(&nameless, ContainerFormat::Gzip, "stem.obj", "stem.obj").unwrap();
    assert_eq!(bytes, fixture("coff/reloc_amd64.obj"));
}

#[test]
fn a_gzip_whose_trailer_does_not_match_is_refused() {
    let mut gz = fixture("containers/named.obj.gz");
    let n = gz.len();
    gz[n - 8] ^= 1; // CRC-32
    let err = extract_container_member(&gz, ContainerFormat::Gzip, "s", "n.obj")
        .unwrap_err()
        .to_string();
    assert!(err.contains("CRC-32"), "{err}");
}
