//! `ar` archives written by real tools (`testdata/build_archives.sh`): every
//! naming convention enumerates, and each object member loads through the
//! same pipeline a loose object does.

use fission_loader::LoadedBinary;
use fission_loader::loader::containers::archive::{
    ArchiveMemberKind, archive_members, select_archive_member,
};
use fission_loader::loader::pipeline::LoaderPipeline;
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Names and kinds of the members a caller can pick (no symbol index or
/// long-name table).
fn pickable(bytes: &[u8]) -> Vec<(String, String)> {
    archive_members(bytes)
        .expect("well-formed")
        .expect("an archive")
        .into_iter()
        .filter(|m| {
            !matches!(
                m.kind,
                ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames
            )
        })
        .map(|m| {
            let kind = match &m.kind {
                ArchiveMemberKind::Object(format) => format.clone(),
                other => other.label().to_string(),
            };
            (m.name, kind)
        })
        .collect()
}

fn load_member(bytes: &[u8], selector: &str) -> LoadedBinary {
    let member = select_archive_member(bytes, selector).expect("member");
    LoadedBinary::from_bytes(bytes[member.range()].to_vec(), selector.to_string())
        .unwrap_or_else(|e| panic!("{selector}: {e}"))
}

fn function_names(binary: &LoadedBinary) -> Vec<&str> {
    binary
        .functions
        .iter()
        .filter(|f| !f.is_import)
        .map(|f| f.name.trim_start_matches('_'))
        .collect()
}

#[test]
fn gnu_archive_of_elf_objects() {
    let bytes = fixture("archive_gnu_elf.a");
    // Archives used to be refused outright; the container route is unchanged.
    let error = LoaderPipeline::load(
        fission_loader::loader::DataBuffer::Heap(bytes.clone()),
        "archive_gnu_elf.a".into(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ContainerRequiresExtraction(UnixArchive)")
    );

    assert_eq!(
        pickable(&bytes),
        [
            ("archive_member_first_elf.o".to_string(), "Elf".to_string()),
            ("second.o".to_string(), "Elf".to_string()),
        ]
    );
    let first = load_member(&bytes, "archive_member_first_elf.o");
    assert!(first.format.starts_with("ELF"), "{}", first.format);
    assert!(function_names(&first).contains(&"first_member_add"));
    let second = load_member(&bytes, "second.o");
    assert!(function_names(&second).contains(&"second_member_twice"));
}

#[test]
fn bsd_archive_of_macho_objects() {
    let bytes = fixture("archive_bsd_macho.a");
    assert_eq!(
        pickable(&bytes),
        [
            (
                "archive_member_first_macho.o".to_string(),
                "MachO".to_string()
            ),
            ("second.o".to_string(), "MachO".to_string()),
        ]
    );
    let second = load_member(&bytes, "second.o");
    assert!(function_names(&second).contains(&"second_member_twice"));
}

#[test]
fn coff_library_of_coff_objects() {
    let bytes = fixture("archive_coff.lib");
    let members = archive_members(&bytes).unwrap().unwrap();
    // lib.exe writes two linker members and a long-name table.
    assert_eq!(
        members
            .iter()
            .filter(|m| m.kind == ArchiveMemberKind::SymbolIndex)
            .count(),
        2
    );
    let first = load_member(&bytes, "archive_member_first_coff.o");
    assert_eq!(first.format, "COFF Object");
    assert!(function_names(&first).contains(&"first_member_add"));
}

#[test]
fn import_library_members_share_a_name_and_the_short_import_is_identified() {
    let bytes = fixture("archive_import.lib");
    let members = pickable(&bytes);
    assert_eq!(members.len(), 4);
    assert!(members.iter().all(|(name, _)| name == "fixture.dll"));
    let short_import = members
        .iter()
        .position(|(_, kind)| kind == "short_import")
        .expect("one short import");

    let error = select_archive_member(&bytes, "fixture.dll").unwrap_err();
    assert!(error.to_string().contains("`fixture.dll@4`"), "{error}");

    let error = select_archive_member(&bytes, &format!("fixture.dll@{}", short_import + 1))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("imports `FixtureImportedFunction` from `fixture.dll`"),
        "{error}"
    );

    // The import descriptor is an ordinary COFF object.
    let descriptor = members
        .iter()
        .position(|(_, kind)| kind == "Coff")
        .expect("a COFF member");
    let loaded = load_member(&bytes, &format!("fixture.dll@{}", descriptor + 1));
    assert_eq!(loaded.format, "COFF Object");
}
