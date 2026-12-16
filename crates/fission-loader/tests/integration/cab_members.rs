//! Cabinet members: stored and MSZIP folders. Oracle for the bytes is the
//! original file (`tests/fixtures/cab/README.md`); `cabextract` agrees.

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
fn a_cabinet_lists_each_file_with_what_it_is() {
    for name in ["cab/mszip_gcab.cab", "cab/stored_gcab.cab"] {
        let cab = fixture(name);
        assert_eq!(
            detect_container(&cab).unwrap(),
            Some(ContainerFormat::Cabinet)
        );
        assert!(has_members(ContainerFormat::Cabinet));
        let members = container_members(&cab, ContainerFormat::Cabinet, "x").unwrap();
        let got: Vec<(&str, usize, &str)> = members
            .iter()
            .map(|m| (m.name.as_str(), m.size, m.kind.label()))
            .collect();
        // `cabextract -l`; directories are written with `/`.
        assert_eq!(
            got,
            vec![
                ("reloc_amd64.obj", 918, "object"),
                ("notes.txt", 11, "other"),
                ("reloc_arm64.obj", 967, "object"),
                ("sub/r.so", 3040, "object"),
            ],
            "{name}"
        );
    }
}

#[test]
fn stored_and_mszip_members_come_out_byte_for_byte() {
    for name in ["cab/mszip_gcab.cab", "cab/stored_gcab.cab"] {
        let cab = fixture(name);
        for (member, original) in [
            ("reloc_amd64.obj", "coff/reloc_amd64.obj"),
            ("reloc_arm64.obj", "coff/reloc_arm64.obj"),
            ("sub/r.so", "plt/plt_riscv64.so"),
        ] {
            let (_, bytes) =
                extract_container_member(&cab, ContainerFormat::Cabinet, "x", member).unwrap();
            assert_eq!(bytes, fixture(original), "{name}: {member}");
        }
    }
}

#[test]
fn blocks_that_use_the_previous_block_as_dictionary_are_expanded() {
    // Two MSZIP blocks; the second refers back into the first, as `makecab`'s do.
    let cab = fixture("cab/mszip_history.cab");
    for (member, original) in [
        ("a.elf", "upx/elf64_static"),
        ("b.elf", "upx/elf64_static"),
        ("c.elf", "upx/elf32_static"),
    ] {
        let (_, bytes) =
            extract_container_member(&cab, ContainerFormat::Cabinet, "x", member).unwrap();
        assert_eq!(bytes, fixture(original), "{member}");
    }
}

#[test]
fn a_damaged_block_is_refused_by_its_checksum() {
    let cab = fixture("cab/mszip_gcab.cab");
    // Flip a bit inside the compressed data, after the header and file table.
    let mut damaged = cab.clone();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x10;
    let err = extract_container_member(&damaged, ContainerFormat::Cabinet, "x", "sub/r.so")
        .expect_err("a damaged block must not load")
        .to_string();
    assert!(err.contains("checksum"), "{err}");
}

#[test]
fn a_truncated_cabinet_is_an_error_not_a_panic() {
    let cab = fixture("cab/mszip_gcab.cab");
    for cut in 0..cab.len() {
        if let Ok(members) = container_members(&cab[..cut], ContainerFormat::Cabinet, "x") {
            for m in members {
                let _ =
                    extract_container_member(&cab[..cut], ContainerFormat::Cabinet, "x", &m.name);
            }
        }
    }
    assert!(container_members(&cab[..cab.len() - 1], ContainerFormat::Cabinet, "x").is_err());
}

#[test]
fn lzx_and_quantum_folders_are_listed_but_refused() {
    let mut cab = fixture("cab/mszip_gcab.cab");
    // CFFOLDER.typeCompress is at 36 + 6 (no reserve): 1 (MSZIP) -> 3 (LZX).
    cab[36 + 6] = 3;
    let members = container_members(&cab, ContainerFormat::Cabinet, "x").unwrap();
    assert!(members.iter().all(|m| m.kind.label() == "other"));
    let err = extract_container_member(&cab, ContainerFormat::Cabinet, "x", "sub/r.so")
        .unwrap_err()
        .to_string();
    assert!(err.contains("LZX"), "{err}");
}
