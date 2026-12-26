//! The disassembly layer's sweep takes the instructions the jump-table layer's
//! scan lifted. The index is the one two separate decodes build.

use std::path::Path;

use fission_loader::loader::LoadedBinary;

use super::{XrefRecord, build_xref_index_with_options};
use crate::analysis::jump_tables::{jump_table_scan_for, jump_table_scan_recording};
use crate::analysis::xref_coverage::XrefAnalysisReport;
use crate::analysis::xrefs::shared_sweep_tests::{mixed_code_fixture, sweep_offered};

/// `fixtures/x64_jump_table.elf`: one function dispatches through a four-case
/// table, so the scan lifts it a second time to reach the cases. Each `hash`
/// is its own entry in the scan's cache.
fn jump_table_fixture(hash: &str) -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_jump_table.elf");
    let mut binary = LoadedBinary::from_file(&path)
        .unwrap_or_else(|err| panic!("load {}: {err}", path.display()));
    binary.hash = hash.to_string();
    binary
}

/// Everything an index is made of: its records in order, and what each layer
/// covered.
fn index_of(binary: &LoadedBinary) -> (Vec<XrefRecord>, XrefAnalysisReport) {
    let index = build_xref_index_with_options(binary, true, false);
    (index.refs, index.analysis)
}

/// The index built while the scan is cold, its sweep offered the scan's
/// lifts, against the index of the same image built after the scan is
/// cached, whose sweep decodes every instruction itself.
fn assert_served_index_is_the_swept_index(cold: &LoadedBinary, warm: &LoadedBinary) {
    let served = index_of(cold);
    assert!(
        sweep_offered() > 0,
        "the sweep was offered the scan's lifts"
    );

    let _ = jump_table_scan_for(warm);
    let swept = index_of(warm);
    assert_eq!(sweep_offered(), 0, "a cached scan has nothing to offer");

    assert_eq!(served, swept);
}

#[test]
fn a_sweep_served_by_the_scan_builds_the_index_of_a_sweep_on_its_own() {
    assert_served_index_is_the_swept_index(
        &mixed_code_fixture("xref-index-served-mixed"),
        &mixed_code_fixture("xref-index-swept-mixed"),
    );
}

#[test]
fn a_sweep_served_by_a_scan_that_lifted_twice_builds_the_same_index() {
    let cold = jump_table_fixture("xref-index-served-table");
    let warm = jump_table_fixture("xref-index-swept-table");
    assert_served_index_is_the_swept_index(&cold, &warm);
    assert_eq!(
        jump_table_scan_for(&cold).edges.len(),
        1,
        "the fixture's dispatch was resolved"
    );
}

#[test]
fn recording_changes_no_scan_and_only_the_run_that_scans_has_lifts() {
    let recorded = jump_table_fixture("scan-recorded");
    let (scan, lifted) = jump_table_scan_recording(&recorded);
    assert!(lifted.is_some_and(|lifted| !lifted.is_empty()));
    assert_eq!(
        *scan,
        *jump_table_scan_for(&jump_table_fixture("scan-plain"))
    );

    let (again, lifted) = jump_table_scan_recording(&recorded);
    assert!(lifted.is_none(), "the cached scan lifted nothing this time");
    assert_eq!(*again, *scan);
}
