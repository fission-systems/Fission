//! Every reason FCS has for not planning a function, not only the first.
//!
//! Diagnostics (`FISSION_PREVIEW_DIAG=1`), never consulted by admission: a
//! decline reason names the first check that failed, so a function with a loop
//! and a `switch` counts once, under whichever is tested first. This answers
//! "what would have to be supported before FCS could plan this function"
//! (coverage proposal, stage 0).

use std::collections::BTreeSet;

use fission_midend_core::ir::{MlilPreviewError, UnsupportedControlFamily};

use super::host::{HOST_MAX_BLOCKS, has_out_of_band_entry, has_virtual_or_irreducible};
use super::view::{case_table, edges_with_own_return, falls_off_end, host_term, leaves_function};
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;

/// The word for a terminator the FCS grammar has no form for. The host's own
/// evidence tells a branch out of the function from a dispatch whose targets it
/// could not resolve; an unconditional one is supported and never asked here.
fn terminator_reason(t: &LoweredTerminator) -> Option<&'static str> {
    match t {
        LoweredTerminator::Switch { .. } => Some("switch"),
        LoweredTerminator::Fallthrough(None) => Some("no-successor"),
        LoweredTerminator::Unsupported { evidence, .. } => Some(match evidence.failure_family {
            UnsupportedControlFamily::ExternalTarget => "external-target",
            UnsupportedControlFamily::MissingTargets => "missing-targets",
            UnsupportedControlFamily::AmbiguousTargets => "ambiguous-targets",
            UnsupportedControlFamily::NonStructuralDispatcher => "non-structural-dispatcher",
            UnsupportedControlFamily::CallRegion => "call-region",
        }),
        LoweredTerminator::Fallthrough(Some(_))
        | LoweredTerminator::Goto(_)
        | LoweredTerminator::Cond { .. }
        | LoweredTerminator::Return(..) => None,
    }
}

/// Kahn's algorithm leaves a block over exactly when there is a cycle.
fn is_cyclic(succ: &[Vec<usize>]) -> bool {
    let mut indegree = vec![0usize; succ.len()];
    succ.iter().flatten().for_each(|&t| indegree[t] += 1);
    let mut ready: Vec<usize> = (0..succ.len()).filter(|&b| indegree[b] == 0).collect();
    let mut ordered = 0;
    while let Some(b) = ready.pop() {
        ordered += 1;
        for &t in &succ[b] {
            indegree[t] -= 1;
            if indegree[t] == 0 {
                ready.push(t);
            }
        }
    }
    ordered < succ.len()
}

fn has_unreachable(succ: &[Vec<usize>]) -> bool {
    let mut seen = vec![false; succ.len()];
    let mut stack = vec![0];
    while let Some(b) = stack.pop() {
        if !std::mem::replace(&mut seen[b], true) {
            stack.extend(succ[b].iter().copied());
        }
    }
    seen.contains(&false)
}

/// Whether the edges into the return block `join` carry values that can be
/// stated neither by its shared `return` nor by one of their own.
fn return_join_is_blocked<H: StructuringHost>(
    host: &mut H,
    (join, term): (usize, &LoweredTerminator),
    preds: &[usize],
) -> Result<bool, MlilPreviewError> {
    let mut values = Vec::new();
    for &p in preds {
        if let Some(value) = host.lower_return_join_expr_for_predecessor(p, join)? {
            values.push((p, value));
        }
    }
    if values.is_empty() {
        return Ok(false);
    }
    let body = host.lower_block_stmts(join)?;
    let term = host_term(host, join, term);
    Ok(edges_with_own_return(&body, term.as_ref(), &values).is_none())
}

/// Reasons read off the lowered terminators, on a fork that is thrown away.
fn terminator_reasons<H: StructuringHost>(host: &mut H) -> BTreeSet<&'static str> {
    let preds = host.predecessors().to_vec();
    host.lower_observed(|h| {
        let mut out = BTreeSet::new();
        for (b, pred) in preds.iter().enumerate() {
            let t = h.lower_block_terminator(b)?;
            let leaves = leaves_function(h, b, &t) || falls_off_end(h, b, &t);
            if !leaves && case_table(h, b, &t).is_none() {
                out.extend(terminator_reason(&t));
            }
            let is_leaf = leaves || matches!(t, LoweredTerminator::Return(..));
            let shared_return = is_leaf && pred.len() >= 2;
            if shared_return && return_join_is_blocked(h, (b, &t), pred)? {
                out.insert("return-join-carries-value");
            }
        }
        Ok(out)
    })
    .unwrap_or_else(|_| BTreeSet::from(["lowering-failed"]))
}

/// Every reason that applies, sorted. Empty when nothing above the planner
/// stands in the way (the planner's own budget may still run out).
pub fn decline_reasons<H: StructuringHost>(host: &mut H) -> BTreeSet<&'static str> {
    if host.block_count() == 0 {
        return BTreeSet::from(["empty"]);
    }
    let mut out = terminator_reasons(host);
    let succ = host.successors();
    let structural = [
        ("too-many-blocks", host.block_count() > HOST_MAX_BLOCKS),
        ("cyclic", is_cyclic(succ)),
        ("unreachable", has_unreachable(succ)),
        ("virtual-or-irreducible", has_virtual_or_irreducible(host)),
        ("out-of-band-entry", has_out_of_band_entry(host)),
    ];
    out.extend(structural.iter().filter(|(_, on)| *on).map(|(r, _)| *r));
    out
}
