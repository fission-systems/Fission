use fission_loader::loader::dwarf::DwarfAnalyzer;
use fission_loader::loader::identity::BinaryIdentityReport;
use fission_loader::loader::packers::{PackingReport, UnpackProvenance};
use fission_loader::{FunctionCandidateInfo, LoadedBinary};
use std::path::PathBuf;

fn fixture() -> LoadedBinary {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_lsda_test.elf");
    LoadedBinary::from_file(path).expect("load LSDA fixture")
}

#[test]
fn clone_contract_shares_identity_and_packing() {
    let binary = fixture();
    let cloned = binary.clone();
    assert!(std::ptr::eq::<BinaryIdentityReport>(
        binary.identity_report.as_deref().unwrap(),
        cloned.identity_report.as_deref().unwrap()
    ));
    assert!(std::ptr::eq::<PackingReport>(
        binary.packing.as_deref().unwrap(),
        cloned.packing.as_deref().unwrap()
    ));
}

#[test]
fn clone_contract_shares_exception_tables() {
    let binary = fixture();
    let cloned = binary.clone();
    assert!(!binary.eh_lsda.is_empty());
    for (address, info) in binary.eh_lsda.iter() {
        assert!(std::ptr::eq(info, cloned.eh_lsda.get(address).unwrap()));
    }
}

#[test]
fn clone_contract_shares_candidates_and_version() {
    let mut binary = fixture();
    binary.function_candidates = vec![FunctionCandidateInfo {
        address: 0x1234,
        name: "candidate".into(),
        origin: "synthetic".into(),
        source_section: None,
    }]
    .into();
    binary.go_version = Some(String::from("go1.22.3").into());
    let cloned = binary.clone();
    assert!(std::ptr::eq(
        binary.function_candidates.as_ptr(),
        cloned.function_candidates.as_ptr()
    ));
    assert!(std::ptr::eq(
        binary.go_version.as_deref().unwrap(),
        cloned.go_version.as_deref().unwrap()
    ));
}

#[test]
fn clone_contract_shares_unpack_provenance() {
    let mut binary = fixture();
    binary.unpacked_from = Some(
        UnpackProvenance {
            packer: "UPX".into(),
            method: "lzma".into(),
            target: "linux/amd64".into(),
            packed_hash: "synthetic".into(),
            packed_size: 10,
            derived_size: 20,
            instructions_executed: None,
            oep: None,
            limitations: vec!["synthetic".into()],
        }
        .into(),
    );
    let cloned = binary.clone();
    assert!(std::ptr::eq::<UnpackProvenance>(
        binary.unpacked_from.as_deref().unwrap(),
        cloned.unpacked_from.as_deref().unwrap()
    ));
}

#[test]
fn clone_contract_mutation_isolated() {
    use std::sync::Arc;

    let mut binary = fixture();
    binary.function_candidates = Arc::new(vec![FunctionCandidateInfo {
        address: 0x1234,
        name: "candidate".into(),
        origin: "synthetic".into(),
        source_section: None,
    }]);
    let mut cloned = binary.clone();
    assert!(Arc::ptr_eq(&binary.eh_lsda, &cloned.eh_lsda));
    assert!(Arc::ptr_eq(
        &binary.function_candidates,
        &cloned.function_candidates
    ));

    Arc::make_mut(&mut cloned.eh_lsda).clear();
    Arc::make_mut(&mut cloned.function_candidates).clear();
    assert!(cloned.eh_lsda.is_empty());
    assert!(cloned.function_candidates.is_empty());
    assert!(!binary.eh_lsda.is_empty());
    assert_eq!(binary.function_candidates.len(), 1);
    assert!(Arc::ptr_eq(&binary.dwarf_lines, &cloned.dwarf_lines));
    assert!(Arc::ptr_eq(
        binary.identity_report.as_ref().unwrap(),
        cloned.identity_report.as_ref().unwrap()
    ));
}

#[test]
fn clone_contract_shares_external_debug_companion() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_split_debug_test.elf");
    let binary = LoadedBinary::from_file(path).expect("load split-debug ELF");
    let cloned = binary.clone();
    assert!(std::ptr::eq(
        binary.external_debug_binary.as_deref().expect("companion"),
        cloned
            .external_debug_binary
            .as_deref()
            .expect("cloned companion")
    ));
    assert!(DwarfAnalyzer::new(&cloned).has_debug_info());
}

#[test]
fn clone_contract_shares_dwarf_line_storage() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
    let binary = LoadedBinary::from_file(path).expect("load enum test ELF");
    assert!(!binary.dwarf_lines.is_empty());
    let cloned = binary.clone();
    assert_eq!(binary.dwarf_lines.len(), cloned.dwarf_lines.len());
    assert!(std::ptr::eq(
        binary.dwarf_lines.as_ptr(),
        cloned.dwarf_lines.as_ptr()
    ));
    assert_eq!(
        binary.line_for_address(0x40110d).unwrap().line,
        cloned.line_for_address(0x40110d).unwrap().line
    );
}
