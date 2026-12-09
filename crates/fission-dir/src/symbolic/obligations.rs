//! Boolean helpers, read/call containment checks and per-side path obligations.

use super::*;

pub(super) fn bool_const(val: bool) -> SymExpr {
    SymExpr::Const {
        val: u64::from(val),
        size: 1,
    }
}

pub(super) fn is_bool_const(expr: &SymExpr) -> Option<bool> {
    match expr {
        SymExpr::Const { val, size: 1 } => Some(*val != 0),
        _ => None,
    }
}

pub(super) fn bool_not(a: &SymExpr) -> SymExpr {
    match is_bool_const(a) {
        Some(v) => bool_const(!v),
        None => SymExpr::new_not(a.clone()),
    }
}

pub(super) fn bool_and(a: &SymExpr, b: &SymExpr) -> SymExpr {
    match (is_bool_const(a), is_bool_const(b)) {
        (Some(false), _) | (_, Some(false)) => bool_const(false),
        (Some(true), _) => b.clone(),
        (_, Some(true)) => a.clone(),
        _ => SymExpr::Ite {
            cond: Box::new(a.clone()),
            t: Box::new(b.clone()),
            f: Box::new(bool_const(false)),
        },
    }
}

pub(super) fn bool_or(a: &SymExpr, b: &SymExpr) -> SymExpr {
    match (is_bool_const(a), is_bool_const(b)) {
        (Some(true), _) | (_, Some(true)) => bool_const(true),
        (Some(false), _) => b.clone(),
        (_, Some(false)) => a.clone(),
        _ => SymExpr::Ite {
            cond: Box::new(a.clone()),
            t: Box::new(bool_const(true)),
            f: Box::new(b.clone()),
        },
    }
}

/// Every read HIR makes must be one PreHIR makes on the same input: the same
/// width at the same address, on an input where PreHIR's read happens too.
///
/// Return values alone cannot see a read HIR adds. `if (p == 0) return 0;
/// return *p;` and `t = *p; if (p == 0) return 0; return t;` return the same
/// value on every input, but the second reads through a null pointer the
/// first never touches, so the machine faults where PreHIR does not. A read
/// HIR drops is no such problem: it can only make HIR fault less.
///
/// `Err` carries the reason the obligation is not discharged; a solver
/// `Unknown` or error is not discharged either.
pub(super) fn check_reads_contained<F>(
    reads: &SideReads,
    domain: Option<&SymExpr>,
    run_sat: &mut F,
) -> Result<(), String>
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let domain = domain.cloned().unwrap_or_else(|| bool_const(true));
    for (n, read) in reads.hir.iter().enumerate() {
        // The same read, guard and all, needs no solver.
        if reads.prehir.contains(read) {
            continue;
        }
        let mut made_by_prehir = bool_const(false);
        // A read after a different number of calls reads another epoch of
        // memory, so it is never the same read.
        for pre in reads
            .prehir
            .iter()
            .filter(|pre| pre.bits == read.bits && pre.epoch == read.epoch)
        {
            let same_place = SymExpr::new_eq(pre.address.clone(), read.address.clone());
            made_by_prehir = bool_or(&made_by_prehir, &bool_and(&pre.guard, &same_place));
        }
        let uncovered = bool_and(&bool_and(&domain, &read.guard), &bool_not(&made_by_prehir));
        let query = SymExpr::new_eq(uncovered, bool_const(true));
        let bits = read.bits;
        match run_sat(&query) {
            Ok(SatResult::Unsat) => {}
            Ok(SatResult::Sat) => {
                return Err(format!(
                    "HIR read {n} ({bits}-bit) happens on inputs where PreHIR makes no {bits}-bit \
                     read at that address -- HIR may read memory the machine code does not"
                ));
            }
            Ok(SatResult::Unknown) => {
                return Err(format!(
                    "solver returned Unknown checking that HIR read {n} ({bits}-bit) is one \
                     PreHIR makes"
                ));
            }
            Err(err) => {
                return Err(format!(
                    "solver failed checking that HIR read {n} ({bits}-bit) is one PreHIR makes: \
                     {err}"
                ));
            }
        }
    }
    Ok(())
}

/// Path pairs the call-sequence check compares, at most: one disjunct each
/// in a single query.
pub(super) const MAX_CALL_SEQUENCE_PAIRS: usize = 4096;

/// Where two call sequences can differ: `true` when their shapes differ
/// (length, a target, an argument count or width), otherwise the disjunction
/// of their argument inequalities -- `None` when that is empty, i.e. the
/// sequences are the same terms.
pub(super) fn call_sequence_mismatch(
    pre: &[SymbolicCall],
    hir: &[SymbolicCall],
) -> Option<SymExpr> {
    if pre.len() != hir.len() {
        return Some(bool_const(true));
    }
    let mut mismatch: Option<SymExpr> = None;
    for (a, b) in pre.iter().zip(hir) {
        if a.target != b.target || a.args.len() != b.args.len() {
            return Some(bool_const(true));
        }
        for (x, y) in a.args.iter().zip(&b.args) {
            if x == y {
                continue;
            }
            // An argument passed at another width is another call: what
            // the callee sees of the wider register is not written in the IR.
            if x.get_bit_width() != y.get_bit_width() {
                return Some(bool_const(true));
            }
            let differs = SymExpr::new_neq(x.clone(), y.clone());
            mismatch = Some(match mismatch {
                Some(m) => bool_or(&m, &differs),
                None => differs,
            });
        }
    }
    mismatch
}

/// Prove that on every input both sides make the same calls, in the same
/// order, with the same arguments: no pair of a PreHIR path and an HIR path
/// both taken on one input differs in its call sequence.
///
/// This is what lets the `k`th call's value be one variable both sides share
/// ([`crate::lower_sym::CallValues`]). By induction on `k`: on a real
/// input, the two executions agree up to their `k`th call, which is then the
/// same call made in the same state, so it returns the same value to both --
/// a value the query ranges over, as it ranges over every value.
///
/// `Ok` is the number of calls the longest path makes; `Err` the reason the
/// obligation is not discharged.
pub(super) fn check_call_sequences_agree<F>(
    prehir: &LoweredFunctionPaths,
    hir: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    run_sat: &mut F,
) -> Result<usize, String>
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let longest = prehir
        .leaves
        .iter()
        .chain(&hir.leaves)
        .map(|leaf| leaf.calls.len())
        .max()
        .unwrap_or(0);
    if longest == 0 {
        return Ok(0);
    }
    let pairs = prehir.leaves.len() * hir.leaves.len();
    if pairs > MAX_CALL_SEQUENCE_PAIRS {
        return Err(format!(
            "{pairs} PreHIR/HIR path pairs to compare call sequences over, more than \
             {MAX_CALL_SEQUENCE_PAIRS}"
        ));
    }
    let mut differs = bool_const(false);
    for pre in &prehir.leaves {
        for post in &hir.leaves {
            if let Some(mismatch) = call_sequence_mismatch(&pre.calls, &post.calls) {
                let both = bool_and(&pre.path_cond, &post.path_cond);
                differs = bool_or(&differs, &bool_and(&both, &mismatch));
            }
        }
    }
    let domain = domain.cloned().unwrap_or_else(|| bool_const(true));
    let query = SymExpr::new_eq(bool_and(&domain, &differs), bool_const(true));
    match run_sat(&query) {
        Ok(SatResult::Unsat) => Ok(longest),
        Ok(SatResult::Sat) => Err(
            "PreHIR and HIR may make different calls (a target, the order, or an argument) on \
             some input"
                .to_string(),
        ),
        Ok(SatResult::Unknown) => {
            Err("solver returned Unknown comparing the two sides' calls".to_string())
        }
        Err(err) => Err(format!(
            "solver failed comparing the two sides' calls: {err}"
        )),
    }
}

/// Tree-visit bound for the symbolic tier's solver queries.
///
/// A return query is a path-condition ITE chain: every leaf's predicate repeats
/// its prefix, so the *tree* (what validation and lowering walk) grows with the
/// square of the leaf count even though its hash-consed DAG stays linear.
/// Measured on a chain of structurally different PreHIR/HIR bodies: 512 leaves
/// = 2.36M visits (6.6k unique DAG nodes, 11.5k AIG nodes), 1024 leaves = 9.4M
/// (13.3k, 23.5k). The solver's expression-depth limit (2048, two levels per
/// leaf of an ITE chain) stops such chains at about 1000 leaves regardless, so
/// 16M is roughly twice the largest query the tier can build. The unique-node
/// and AIG bounds stay at their defaults (250k / 2M): those queries use under
/// 2% of them.
pub(super) const SYMBOLIC_QUERY_EXPR_VISITS: usize = 16_000_000;

/// A solver bounded for the symbolic tier's queries (see
/// [`SYMBOLIC_QUERY_EXPR_VISITS`]).
pub(super) fn symbolic_query_solver() -> Solver {
    let mut solver = Solver::new();
    let defaults = fission_solver::aig::LoweringBudget::default();
    solver.set_lowering_budget(fission_solver::aig::LoweringBudget {
        max_expr_visits: SYMBOLIC_QUERY_EXPR_VISITS,
        ..defaults
    });
    solver
}

pub(super) fn default_solver_sat(constraint: &SymExpr) -> Result<SatResult, String> {
    let mut solver = symbolic_query_solver();
    solver.assert(constraint.clone());
    solver.check_sat().map_err(|err| err.to_string())
}

pub(super) fn check_side_path_obligations_with_runner<F>(
    side: &str,
    paths: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    options: SymbolicVerificationOptions,
    from_ast_lowering: bool,
    run_sat: &mut F,
) -> SidePathObligationReport
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let mut void_return_count = 0usize;
    let mut fallthrough_count = 0usize;
    let mut unresolved_goto_count = 0usize;
    let mut cyclic_goto_count = 0usize;
    let mut nonreturning_count = 0usize;
    let mut fault_count = 0usize;
    let mut unsupported_count = 0usize;
    let mut return_leaves: Vec<(&SymExpr, &SymExpr)> = Vec::new();

    for leaf in &paths.leaves {
        match &leaf.exit {
            SymbolicExitKind::ReturnValue(val) => return_leaves.push((&leaf.path_cond, val)),
            SymbolicExitKind::VoidReturn => void_return_count += 1,
            SymbolicExitKind::Fallthrough => fallthrough_count += 1,
            SymbolicExitKind::UnresolvedGoto(_) => unresolved_goto_count += 1,
            SymbolicExitKind::CyclicGoto(_) => cyclic_goto_count += 1,
            SymbolicExitKind::NonReturning(_) => nonreturning_count += 1,
            SymbolicExitKind::Fault(_) => fault_count += 1,
            SymbolicExitKind::Unsupported(_) => unsupported_count += 1,
        }
    }

    let total_leaves = paths.leaves.len();
    let return_leaf_count = return_leaves.len();
    let complete_exit_modeling = if total_leaves == 0 {
        ObligationStatus::Failed {
            detail: format!("{side} explored zero paths"),
        }
    } else if return_leaf_count != total_leaves {
        ObligationStatus::Failed {
            detail: format!(
                "{side} has non-value exits (void={void_return_count}, fallthrough={fallthrough_count}, \
                 unresolved_goto={unresolved_goto_count}, cyclic_goto={cyclic_goto_count}, \
                 nonreturning={nonreturning_count}, fault={fault_count}, unsupported={unsupported_count})"
            ),
        }
    } else {
        let mut shape_err = None;
        let expected_bits = return_leaves[0].1.get_bit_width();
        if !(1..=64).contains(&expected_bits) {
            shape_err = Some(format!(
                "{side} return leaf has unsupported {expected_bits}-bit width"
            ));
        } else {
            for (cond, val) in &return_leaves {
                if cond.get_sort() != Sort::BitVector(1) {
                    shape_err = Some(format!(
                        "{side} path predicate must have 1-bit bitvector sort, got {:?}",
                        cond.get_sort()
                    ));
                    break;
                }
                let val_bits = val.get_bit_width();
                if val_bits != expected_bits {
                    shape_err = Some(format!(
                        "{side} return branches produce mismatched widths ({val_bits}-bit vs {expected_bits}-bit)"
                    ));
                    break;
                }
            }
        }
        match shape_err {
            Some(detail) => ObligationStatus::Failed { detail },
            None => ObligationStatus::Discharged,
        }
    };

    if !complete_exit_modeling.is_discharged() {
        let detail = format!("{side} exits are incomplete; coverage/exclusivity not discharged");
        return SidePathObligationReport {
            total_leaves,
            return_leaf_count,
            void_return_count,
            fallthrough_count,
            unresolved_goto_count,
            cyclic_goto_count,
            nonreturning_count,
            fault_count,
            unsupported_count,
            explored_steps: paths.explored_steps,
            budget_limit: paths.budget_limit,
            complete_exit_modeling,
            path_coverage: ObligationStatus::Failed {
                detail: detail.clone(),
            },
            path_exclusivity: ObligationStatus::Failed { detail },
            overlap_value_consistency: None,
            reachable_leaf_count: None,
            unreachable_leaf_count: None,
            leaf_reachability: None,
        };
    }

    let effective_domain = domain.cloned().unwrap_or_else(|| bool_const(true));

    let (path_coverage, path_exclusivity, overlap_value_consistency) = if from_ast_lowering
        && !options.solver_check_lowered_paths
    {
        // Every `If` forks on `c` / `!c` under the same prefix and `Goto`/`Block`
        // keep the prefix, so lowered leaves partition the domain: no solver
        // query is needed (the solver check is opt-in, see the option docs).
        (
            ObligationStatus::DischargedByConstruction,
            ObligationStatus::DischargedByConstruction,
            None,
        )
    } else if return_leaf_count > options.max_solver_checked_leaves {
        let detail = format!(
            "{side} return leaf count ({return_leaf_count}) exceeds obligation check budget ({})",
            options.max_solver_checked_leaves
        );
        (
            ObligationStatus::SkippedBudget {
                detail: detail.clone(),
            },
            ObligationStatus::SkippedBudget { detail },
            None,
        )
    } else {
        // Single O(n) linear pass building union (`seen`) and pairwise overlap
        // (`overlap`) circuits over the return-leaf path predicates.
        let mut seen = bool_const(false);
        let mut overlap = bool_const(false);
        for (cond, _) in &return_leaves {
            overlap = bool_or(&overlap, &bool_and(&seen, cond));
            seen = bool_or(&seen, cond);
        }

        let not_covered = bool_and(&effective_domain, &bool_not(&seen));
        let coverage_query = SymExpr::new_eq(not_covered, bool_const(true));
        let path_coverage = match run_sat(&coverage_query) {
            Ok(SatResult::Unsat) => ObligationStatus::Discharged,
            Ok(SatResult::Sat) => ObligationStatus::Failed {
                detail: format!("{side} path predicates fail to cover the input domain"),
            },
            Ok(SatResult::Unknown) => ObligationStatus::Unknown {
                detail: format!("{side} path-coverage check returned solver Unknown"),
            },
            Err(err) => ObligationStatus::Unknown {
                detail: format!("{side} path-coverage solver check failed: {err}"),
            },
        };

        let overlap_in_domain = bool_and(&effective_domain, &overlap);
        let overlap_query = SymExpr::new_eq(overlap_in_domain, bool_const(true));
        let (path_exclusivity, overlap_value_consistency) = match run_sat(&overlap_query) {
            Ok(SatResult::Unsat) => (ObligationStatus::Discharged, None),
            Ok(SatResult::Sat) => {
                let mut has_val = bool_const(false);
                let mut first_val = return_leaves[0].1.clone();
                let mut conflict = bool_const(false);
                for (cond, val) in &return_leaves {
                    let neq = SymExpr::new_neq(first_val.clone(), (*val).clone());
                    conflict = bool_or(&conflict, &bool_and(&has_val, &bool_and(cond, &neq)));
                    let take_first = bool_and(&bool_not(&has_val), cond);
                    first_val = match is_bool_const(&take_first) {
                        Some(true) => (*val).clone(),
                        Some(false) => first_val,
                        None => SymExpr::Ite {
                            cond: Box::new(take_first),
                            t: Box::new((*val).clone()),
                            f: Box::new(first_val),
                        },
                    };
                    has_val = bool_or(&has_val, cond);
                }
                let conflict_in_domain = bool_and(&effective_domain, &conflict);
                let conflict_query = SymExpr::new_eq(conflict_in_domain, bool_const(true));
                let consistency = match run_sat(&conflict_query) {
                    Ok(SatResult::Unsat) => ObligationStatus::Discharged,
                    Ok(SatResult::Sat) => ObligationStatus::Failed {
                        detail: format!(
                            "{side} overlapping path predicates produce conflicting return values"
                        ),
                    },
                    Ok(SatResult::Unknown) => ObligationStatus::Unknown {
                        detail: format!("{side} overlap-consistency check returned solver Unknown"),
                    },
                    Err(err) => ObligationStatus::Unknown {
                        detail: format!("{side} overlap-consistency solver check failed: {err}"),
                    },
                };
                (
                    ObligationStatus::Failed {
                        detail: format!(
                            "{side} path predicates overlap on at least one in-domain input"
                        ),
                    },
                    Some(consistency),
                )
            }
            Ok(SatResult::Unknown) => (
                ObligationStatus::Unknown {
                    detail: format!("{side} path-exclusivity check returned solver Unknown"),
                },
                None,
            ),
            Err(err) => (
                ObligationStatus::Unknown {
                    detail: format!("{side} path-exclusivity solver check failed: {err}"),
                },
                None,
            ),
        };

        (path_coverage, path_exclusivity, overlap_value_consistency)
    };

    let (reachable_leaf_count, unreachable_leaf_count, leaf_reachability) = if !options
        .check_leaf_reachability
    {
        (None, None, None)
    } else if return_leaf_count > options.max_leaf_reachability_checks {
        (
            None,
            None,
            Some(ObligationStatus::SkippedBudget {
                detail: format!(
                    "{side} leaf reachability count ({return_leaf_count}) exceeds budget ({})",
                    options.max_leaf_reachability_checks
                ),
            }),
        )
    } else {
        let mut reachable = 0usize;
        let mut unreachable = 0usize;
        let mut unknown_detail = None;
        for (cond, _) in &return_leaves {
            let leaf_q = SymExpr::new_eq(bool_and(&effective_domain, cond), bool_const(true));
            match run_sat(&leaf_q) {
                Ok(SatResult::Sat) => reachable += 1,
                Ok(SatResult::Unsat) => unreachable += 1,
                Ok(SatResult::Unknown) => {
                    unknown_detail = Some(format!(
                        "{side} leaf reachability check returned solver Unknown"
                    ));
                    break;
                }
                Err(err) => {
                    unknown_detail = Some(format!("{side} leaf reachability check failed: {err}"));
                    break;
                }
            }
        }
        match unknown_detail {
            Some(detail) => (
                Some(reachable),
                Some(unreachable),
                Some(ObligationStatus::Unknown { detail }),
            ),
            None => (
                Some(reachable),
                Some(unreachable),
                Some(ObligationStatus::Discharged),
            ),
        }
    };

    SidePathObligationReport {
        total_leaves,
        return_leaf_count,
        void_return_count,
        fallthrough_count,
        unresolved_goto_count,
        cyclic_goto_count,
        nonreturning_count,
        fault_count,
        unsupported_count,
        explored_steps: paths.explored_steps,
        budget_limit: paths.budget_limit,
        complete_exit_modeling,
        path_coverage,
        path_exclusivity,
        overlap_value_consistency,
        reachable_leaf_count,
        unreachable_leaf_count,
        leaf_reachability,
    }
}

/// Evaluate structural exit completeness, domain coverage, path exclusivity,
/// overlap consistency, and opt-in leaf reachability for one lowered function.
///
/// `paths` are treated as untrusted: coverage and exclusivity are always
/// checked by the solver (bounded by `max_solver_checked_leaves`).
#[must_use]
pub fn check_side_path_obligations(
    side: &str,
    paths: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    options: SymbolicVerificationOptions,
) -> SidePathObligationReport {
    let mut runner = default_solver_sat;
    // The caller's paths carry no provenance, so nothing is trusted by construction.
    check_side_path_obligations_with_runner(side, paths, domain, options, false, &mut runner)
}

pub(super) fn side_exclusivity_discharged(
    report: &SidePathObligationReport,
    policy: OverlapPolicy,
) -> bool {
    match &report.path_exclusivity {
        ObligationStatus::Discharged | ObligationStatus::DischargedByConstruction => true,
        ObligationStatus::Failed { .. } => {
            policy == OverlapPolicy::AllowConsistentOverlap
                && matches!(
                    &report.overlap_value_consistency,
                    Some(status) if status.is_discharged()
                )
        }
        ObligationStatus::Unknown { .. } | ObligationStatus::SkippedBudget { .. } => false,
    }
}

pub(super) fn side_obligations_discharged(
    report: &SidePathObligationReport,
    policy: OverlapPolicy,
) -> bool {
    let reachability_ok = match &report.leaf_reachability {
        None => true,
        Some(status) => status.is_discharged(),
    };
    report.complete_exit_modeling.is_discharged()
        && report.path_coverage.is_discharged()
        && side_exclusivity_discharged(report, policy)
        && reachability_ok
}

pub(super) fn check_domain_non_vacuity_with_runner<F>(
    param_specs: &[ParamSpec],
    domain: Option<&SymbolicDomainAssumption>,
    run_sat: &mut F,
) -> (ObligationStatus, DomainNonVacuityStatus, Option<String>)
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let Some(domain) = domain else {
        return (
            ObligationStatus::DischargedByConstruction,
            DomainNonVacuityStatus::UnconstrainedNonEmpty,
            None,
        );
    };

    if domain.predicate.get_sort() != Sort::BitVector(1) {
        let detail = format!(
            "domain assumption '{}' must have 1-bit bitvector sort, got {:?}",
            domain.description,
            domain.predicate.get_sort()
        );
        return (
            ObligationStatus::Failed {
                detail: detail.clone(),
            },
            DomainNonVacuityStatus::Unproved {
                description: domain.description.clone(),
                detail: detail.clone(),
            },
            Some(detail),
        );
    }

    let known_vars: HashMap<SymNodeId, u32> = param_specs
        .iter()
        .map(|spec| (spec.var_id, spec.width_bits))
        .collect();
    let mut foreign_var = None;
    domain.predicate.visit_preorder(&mut |expr| {
        if foreign_var.is_none()
            && let SymExpr::Var { id, name, .. } = expr
            && !known_vars.contains_key(id)
        {
            foreign_var = Some(format!(
                "domain assumption '{}' references unbound variable '{name}' (id={id})",
                domain.description
            ));
        }
    });
    if let Some(detail) = foreign_var {
        return (
            ObligationStatus::Failed {
                detail: detail.clone(),
            },
            DomainNonVacuityStatus::Unproved {
                description: domain.description.clone(),
                detail: detail.clone(),
            },
            Some(detail),
        );
    }

    let sat_query = SymExpr::new_eq(domain.predicate.clone(), bool_const(true));
    match run_sat(&sat_query) {
        Ok(SatResult::Sat) => (
            ObligationStatus::Discharged,
            DomainNonVacuityStatus::ConstrainedSatisfiable {
                description: domain.description.clone(),
            },
            None,
        ),
        Ok(SatResult::Unsat) => {
            let detail = format!(
                "domain assumption '{}' is contradictory/unsatisfiable; rejecting vacuous equivalence",
                domain.description
            );
            (
                ObligationStatus::Failed {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::VacuousContradictory {
                    description: domain.description.clone(),
                },
                Some(detail),
            )
        }
        Ok(SatResult::Unknown) => {
            let detail = format!(
                "domain non-vacuity check for '{}' returned solver Unknown",
                domain.description
            );
            (
                ObligationStatus::Unknown {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::Unproved {
                    description: domain.description.clone(),
                    detail: detail.clone(),
                },
                Some(detail),
            )
        }
        Err(err) => {
            let detail = format!(
                "domain non-vacuity check for '{}' failed: {err}",
                domain.description
            );
            (
                ObligationStatus::Unknown {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::Unproved {
                    description: domain.description.clone(),
                    detail: detail.clone(),
                },
                Some(detail),
            )
        }
    }
}

pub(super) fn side_has_budget_skip(report: &SidePathObligationReport) -> Option<String> {
    if let ObligationStatus::SkippedBudget { detail } = &report.path_coverage {
        return Some(detail.clone());
    }
    if let ObligationStatus::SkippedBudget { detail } = &report.path_exclusivity {
        return Some(detail.clone());
    }
    if let Some(ObligationStatus::SkippedBudget { detail }) = &report.overlap_value_consistency {
        return Some(detail.clone());
    }
    if let Some(ObligationStatus::SkippedBudget { detail }) = &report.leaf_reachability {
        return Some(detail.clone());
    }
    None
}

pub(super) fn summarize_obligation_failure(obligations: &SymbolicPathObligationReport) -> String {
    if !obligations.domain_non_vacuity.is_discharged() {
        match &obligations.domain_non_vacuity {
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail } => return detail.clone(),
            ObligationStatus::Discharged | ObligationStatus::DischargedByConstruction => {}
        }
    }
    for side in [&obligations.prehir, &obligations.hir] {
        for status in [&side.complete_exit_modeling, &side.path_coverage] {
            if let ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail } = status
            {
                return detail.clone();
            }
        }
        if let Some(
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail },
        ) = &side.overlap_value_consistency
        {
            return detail.clone();
        }
        if let ObligationStatus::Failed { detail }
        | ObligationStatus::Unknown { detail }
        | ObligationStatus::SkippedBudget { detail } = &side.path_exclusivity
        {
            return detail.clone();
        }
        if let Some(
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail },
        ) = &side.leaf_reachability
        {
            return detail.clone();
        }
    }
    "symbolic path obligations were not discharged".to_string()
}
