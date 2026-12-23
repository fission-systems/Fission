//! Jump-table layer: one `Jump` record per (dispatch instruction, case target).

use fission_loader::loader::LoadedBinary;

use super::build::{
    XrefIndexBuilder, resolve_enclosing_function_ranges, sorted_function_ranges_in_sections,
};
use super::model::{
    XrefEvidence, XrefKind, XrefSource, XrefSourceCategory, XrefSourceLayer, XrefTarget,
};
use crate::analysis::jump_tables::jump_table_scan_for;
use crate::analysis::xref_coverage::{
    XrefAnalysisLayer, XrefCoverageUnit, XrefLayerCoverage, XrefOmissionReason,
};

pub(crate) fn push_jump_table_layer(
    builder: &mut XrefIndexBuilder,
    binary: &LoadedBinary,
) -> XrefLayerCoverage {
    let mut coverage = XrefLayerCoverage::requested(
        XrefAnalysisLayer::JumpTable,
        "case targets of table-driven dispatches in discovered non-import functions, as inferred by the lifter from a bounded readable table",
        XrefCoverageUnit::DiscoveredFunction,
    );
    let scan = jump_table_scan_for(binary);
    coverage.candidate_units = scan.candidate_functions;
    coverage.completed_units = scan
        .candidate_functions
        .saturating_sub(scan.omitted_functions);
    coverage.omit(
        XrefOmissionReason::InstructionDecodeFailed,
        scan.omitted_functions,
    );

    let ranges = sorted_function_ranges_in_sections(binary);
    for (&site, targets) in &scan.edges {
        let enclosing = resolve_enclosing_function_ranges(&ranges, site, 0x40);
        for &target in targets {
            builder.push_record(
                XrefSource {
                    address: site,
                    category: XrefSourceCategory::Instruction {
                        enclosing_function: enclosing,
                    },
                },
                XrefTarget {
                    address: Some(target),
                    symbol: None,
                },
                XrefKind::Jump,
                fission_loader::Confidence::Medium,
                XrefEvidence {
                    layer: XrefSourceLayer::JumpTable,
                    instruction_mnemonic: None,
                    pcode_op: Some("BRANCHIND".to_string()),
                    relocation_kind: None,
                    relocation_type: None,
                    relocation_size: None,
                    relocation_addend: None,
                    symbol_name: None,
                    note: Some(format!("jump_table; cases={}", targets.len())),
                },
            );
            coverage.records_emitted += 1;
        }
    }
    coverage.finalize();
    coverage
}
