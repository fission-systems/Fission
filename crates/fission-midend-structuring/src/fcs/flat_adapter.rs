//! Direct FCS adapter over an immutable [`FlatPreHirFunction`] (ADR 0046, NB-02).
//!
//! Runs `validate -> View -> Plan -> Emit -> Check -> PreHirFunction` directly
//! over block-level PreHIR with zero builder callbacks, zero cloning, and no
//! `StructuringHost` dependency.

use std::rc::Rc;

use fission_midend_core::ir::StmtOrigin;
use fission_midend_prehir::util::expr_has_side_effecting_call;
use fission_midend_prehir::{
    BlockId, FlatPreHirFunction, FlatPreHirValidationReport, FlatTerm, PreHirFunction, PreHirStmt,
    validate_flat_prehir,
};

use super::cert::Region;
use super::cfg::{Cfg, Decline, Term};
use super::check::{CheckError, check};
use super::check_view::check_view;
use super::dispatch::{Original, Widths};
use super::emit::{CaseTable, EmitError, materialize};
use super::host::{HostDecline, HostPlan, certificate, to_pre_hir};
use super::view::{EdgeReturns, HostBody, HostTables, HostTerm, ends_in_return, rewrite};
use crate::helpers::block_label;

/// Configuration for [`structure_flat_prehir_by_fcs`] and
/// [`structure_flat_prehir_by_fcs_detailed`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlatFcsConfig {
    pub plan: HostPlan,
}

/// Reason FCS did not emit a structured body for a [`FlatPreHirFunction`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlatFcsDecline {
    InvalidInput(FlatPreHirValidationReport),
    Admission(Decline),
    /// An open jump table's `fallback_stmt` does not end every path in `return`.
    UnsupportedOpenSwitchFallback {
        block: BlockId,
    },
    ViewRewrite(HostDecline),
    ViewMismatch(CheckError),
    Emit(EmitError),
    LabelResolution,
}

/// Result of running FCS directly on a [`FlatPreHirFunction`].
#[derive(Debug)]
pub enum FlatFcsOutcome {
    Declined(FlatFcsDecline),
    /// The independent checker refused FCS's own output.
    Rejected {
        cert: Vec<Rc<Region>>,
        error: CheckError,
    },
    /// Accepted, structured [`PreHirFunction`].
    Emitted {
        cert: Vec<Rc<Region>>,
        function: PreHirFunction,
    },
}

impl FlatFcsOutcome {
    /// Short stable label suitable for telemetry tallies.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Emitted { .. } => "emitted",
            Self::Rejected { .. } => "rejected",
            Self::Declined(decline) => match decline {
                FlatFcsDecline::InvalidInput(_) => "invalid-input",
                FlatFcsDecline::Admission(_) => "admission-other",
                FlatFcsDecline::UnsupportedOpenSwitchFallback { .. } => {
                    "unsupported-open-switch-fallback"
                }
                FlatFcsDecline::ViewRewrite(_) => "view-rewrite",
                FlatFcsDecline::ViewMismatch(_) => "view-mismatch",
                FlatFcsDecline::Emit(_) => "emit-error",
                FlatFcsDecline::LabelResolution => "label-resolution",
            },
        }
    }
}

/// Lower `func` through FCS without `StructuringHost`, returning full outcome details.
#[must_use]
pub fn structure_flat_prehir_by_fcs_detailed(
    func: &FlatPreHirFunction,
    config: &FlatFcsConfig,
) -> FlatFcsOutcome {
    if let Err(report) = validate_flat_prehir(func) {
        return FlatFcsOutcome::Declined(FlatFcsDecline::InvalidInput(report));
    }

    let (cfg_terms, tables, computes_only) = match convert_blocks(func) {
        Ok(converted) => converted,
        Err(decline) => return FlatFcsOutcome::Declined(decline),
    };

    let entries: Vec<usize> = func.entries().into_iter().map(BlockId::index).collect();
    let cfg = match Cfg::whole(cfg_terms, entries) {
        Ok(cfg) => cfg,
        Err(decline) => return FlatFcsOutcome::Declined(FlatFcsDecline::Admission(decline)),
    };

    let own = EdgeReturns::new();
    let widths = declared_widths(func);
    let original = Original {
        cfg: &cfg,
        tables: &tables,
        own: &own,
        computes_only: &computes_only,
        widths: &widths,
    };

    let view = match rewrite(original) {
        Ok(view) => view,
        Err(decline) => return FlatFcsOutcome::Declined(FlatFcsDecline::ViewRewrite(decline)),
    };
    if let Err(error) = check_view(original, &view) {
        return FlatFcsOutcome::Declined(FlatFcsDecline::ViewMismatch(error));
    }

    let cert = certificate(&view, config.plan);
    let stmts = match materialize(&view.cfg, &cert, &view.tables) {
        Ok(stmts) => stmts,
        Err(error) => return FlatFcsOutcome::Declined(FlatFcsDecline::Emit(error)),
    };
    if let Err(error) = check(&view.cfg, &view.tables, &cert, &stmts) {
        return FlatFcsOutcome::Rejected { cert, error };
    }

    let label = |node: usize| {
        let block_idx = *view.blocks.get(node)?;
        Some(block_label(func.blocks.get(block_idx)?.target_key))
    };
    let Some(body) = to_pre_hir(&label, &stmts) else {
        return FlatFcsOutcome::Declined(FlatFcsDecline::LabelResolution);
    };
    FlatFcsOutcome::Emitted {
        cert,
        function: func.to_prehir_function(body),
    }
}

/// Convenience wrapper returning the accepted [`PreHirFunction`], if any.
#[must_use]
pub fn structure_flat_prehir_by_fcs(
    func: &FlatPreHirFunction,
    config: &FlatFcsConfig,
) -> Option<PreHirFunction> {
    match structure_flat_prehir_by_fcs_detailed(func, config) {
        FlatFcsOutcome::Emitted { function, .. } => Some(function),
        FlatFcsOutcome::Declined(_) | FlatFcsOutcome::Rejected { .. } => None,
    }
}

type ConvertedGraph = (Vec<Term>, HostTables, Vec<bool>);

fn convert_blocks(func: &FlatPreHirFunction) -> Result<ConvertedGraph, FlatFcsDecline> {
    let n = func.blocks.len();
    let mut cfg_terms = Vec::with_capacity(n);
    let mut bodies: Vec<HostBody> = Vec::with_capacity(n);
    let mut host_terms: Vec<Option<HostTerm>> = Vec::with_capacity(n);
    let mut cases: Vec<Option<CaseTable>> = Vec::with_capacity(n);
    let mut empty = Vec::with_capacity(n);
    let mut can_leave = Vec::with_capacity(n);
    let mut computes_only = Vec::with_capacity(n);

    for block in &func.blocks {
        let mut stmts = block.stmts.clone();
        let (cfg_term, host_term, case_table) = match &block.term {
            FlatTerm::Jump { target } => (Term::Br(target.index()), None, None),
            FlatTerm::Branch {
                cond,
                origin,
                then_target,
                else_target,
            } => {
                if then_target == else_target {
                    if expr_has_side_effecting_call(cond) {
                        stmts.push(PreHirStmt::Expr(cond.clone(), *origin));
                    }
                    (Term::Br(then_target.index()), None, None)
                } else {
                    (
                        Term::Cond(then_target.index(), else_target.index()),
                        Some(HostTerm::Cond(cond.clone(), *origin)),
                        None,
                    )
                }
            }
            FlatTerm::Switch {
                selector,
                origin,
                cases: switch_cases,
                default,
                fallback_stmt,
            } => {
                let mut flat_cases = Vec::new();
                for case in switch_cases {
                    for &value in &case.values {
                        flat_cases.push((value, case.target.index()));
                    }
                }
                if let Some(stmt) = fallback_stmt {
                    if !ends_in_return(stmt) {
                        return Err(FlatFcsDecline::UnsupportedOpenSwitchFallback {
                            block: block.id,
                        });
                    }
                    let mut targets: Vec<usize> = flat_cases.iter().map(|&(_, t)| t).collect();
                    targets.sort_unstable();
                    targets.dedup();
                    let cfg_term = match targets.as_slice() {
                        [only] => Term::Br(*only),
                        _ => Term::switch(targets),
                    };
                    let open = HostTerm::Open {
                        target: selector.clone(),
                        origin: *origin,
                        cases: flat_cases,
                        otherwise: Box::new(stmt.clone()),
                    };
                    (cfg_term, Some(open), None)
                } else {
                    let table = CaseTable::new(flat_cases, default.map(BlockId::index));
                    let targets = table.targets();
                    if targets.len() == 1 {
                        if expr_has_side_effecting_call(selector) {
                            stmts.push(PreHirStmt::Expr(selector.clone(), *origin));
                        }
                        (Term::Br(targets[0]), None, None)
                    } else {
                        (
                            Term::switch(targets),
                            Some(HostTerm::Switch(selector.clone(), *origin)),
                            Some(table),
                        )
                    }
                }
            }
            FlatTerm::Return { value, origin } => {
                (Term::Ret, Some(HostTerm::Ret(value.clone(), *origin)), None)
            }
            FlatTerm::Leave { stmt } => (Term::Ret, Some(HostTerm::Leave(stmt.clone())), None),
            FlatTerm::Trap { stmt: Some(stmt) } => {
                (Term::Ret, Some(HostTerm::Leave(stmt.clone())), None)
            }
            FlatTerm::Trap { stmt: None } => {
                (Term::Ret, Some(HostTerm::Ret(None, StmtOrigin::NONE)), None)
            }
        };

        let is_empty = stmts.is_empty();
        empty.push(is_empty);
        can_leave.push(
            cfg_term == Term::Ret
                && is_empty
                && super::view::is_pure_return_term(host_term.as_ref()),
        );
        bodies.push(stmts);
        cfg_terms.push(cfg_term);
        host_terms.push(host_term);
        cases.push(case_table);
        computes_only.push(block.only_computes);
    }

    Ok((
        cfg_terms,
        HostTables {
            bodies,
            terms: host_terms,
            cases,
            empty,
            can_leave,
        },
        computes_only,
    ))
}

fn declared_widths(func: &FlatPreHirFunction) -> Widths {
    let pointer_bits = func.abi.pointer_bits();
    func.bindings
        .iter()
        .filter_map(|binding| {
            let bits = binding.bit_width(&func.storages, pointer_bits)?;
            Some((binding.name.clone(), bits))
        })
        .collect()
}
