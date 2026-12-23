//! Irreducible functions structured by FCS with every edge in place.

use super::NirFunc;
use super::structuring::forced_driver;
use crate::midend::builder::state::WholeGraph;
use fission_midend_structuring::cleanup::BlockLayout;
use fission_midend_structuring::fcs::host::{
    HostConfig, HostOutcome, fcs_driver_enabled, structure_by_fcs_detailed,
};
use fission_midend_structuring::{StructuringHost, structuring_diag_enabled};

/// Whether FCS gets irreducible functions as they are, in front of node
/// splitting: research runs that force it only. FCS cuts the edges it cannot
/// nest itself and copies no block (ADR 0038, stage 3).
pub(crate) fn fcs_takes_whole_graphs() -> bool {
    forced_driver().is_some_and(|want| want.eq_ignore_ascii_case("FCS")) && fcs_driver_enabled()
}

/// Structure the whole graph by FCS. The other drivers need a reducible one,
/// so there is nothing to go on with when FCS declines.
pub(super) fn commit_unsplit_by_fcs(ir: &mut NirFunc<'_, '_>) -> Result<(), String> {
    let taken = structure(ir);
    if structuring_diag_enabled() {
        let taken = taken.as_ref().map_or_else(String::as_str, |()| "committed");
        eprintln!("[DIAG] FCS on the whole graph: {taken}");
    }
    taken
}

fn structure(ir: &mut NirFunc<'_, '_>) -> Result<(), String> {
    let config = HostConfig::default();
    let outcome = structure_by_fcs_detailed(ir.builder, &config).map_err(|e| e.to_string())?;
    let HostOutcome::Emitted { body, .. } = outcome else {
        return Err(outcome.reason().to_owned());
    };
    let protected = ir.builder.lsda_landing_pad_labels();
    let body = crate::midend::structuring::finalize_structured_body(&protected, body);
    ir.set_structured_body(body);
    ir.builder.block_layout = BlockLayout::Decided;
    ir.builder.whole_graph = WholeGraph::Structured;
    Ok(())
}
