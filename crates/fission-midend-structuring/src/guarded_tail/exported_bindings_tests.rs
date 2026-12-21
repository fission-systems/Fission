//! The export scan against the scan that indexed the follow tail up front.

use super::*;
use crate::guarded_tail::body_index::body_index_tests::any_body;
use crate::guarded_tail::types::GuardedTailReadKind;

type Scan = (
    Result<Vec<GuardedTailExportedBinding>, GuardedTailExecutionRejection>,
    Vec<(StructuringCounter, usize)>,
);

/// The scan as it was: both tail tables are built before the middle is looked
/// at, and the middle is asked whether it terminates once per binding.
fn eager_scan(middle: &[PreHirStmt], follow_tail: &[PreHirStmt]) -> Scan {
    let mut bumps = Vec::new();
    let mut bump = |counter, amount| bumps.push((counter, amount));
    let result = (|| {
        let mut bindings = Vec::new();
        let tail_read_kinds: Vec<HashMap<&str, GuardedTailReadKind>> = follow_tail
            .iter()
            .map(|stmt| {
                let mut kinds = HashMap::default();
                crate::guarded_tail::pure_hir::collect_stmt_read_kinds(stmt, &mut kinds);
                kinds
            })
            .collect();
        let tail_def_counts: Vec<HashMap<&str, usize>> = follow_tail
            .iter()
            .map(|stmt| {
                let mut defs = HashMap::default();
                crate::guarded_tail_pure::collect_stmt_var_defs(stmt, &mut defs);
                defs
            })
            .collect();

        for (def_stmt_idx, stmt) in middle.iter().enumerate() {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(binding_name),
                rhs,
                ..
            } = stmt
            else {
                continue;
            };
            let mut read_sites = Vec::new();
            let mut follow_redefined = false;
            let mut nondominated_reads = 0usize;
            let always_terminates =
                crate::guarded_tail::pure_hir::statement_sequence_always_terminates(middle);
            if !always_terminates {
                for (stmt_idx, stmt) in follow_tail.iter().enumerate() {
                    let reads_here = tail_read_kinds[stmt_idx]
                        .get(binding_name.as_str())
                        .copied();
                    let defs_here = tail_def_counts[stmt_idx]
                        .get(binding_name.as_str())
                        .copied()
                        .unwrap_or(0);
                    if follow_redefined {
                        if reads_here.is_some() {
                            nondominated_reads += 1;
                        }
                        continue;
                    }
                    if let Some(kind) = reads_here {
                        if defs_here > 0 && !reads_precede_the_definition(stmt, binding_name) {
                            bump(
                                StructuringCounter::guarded_tail_replacement_read_rejected_nondominated_count,
                                read_sites.len() + 1,
                            );
                            return Err(GuardedTailExecutionRejection::ReplacementIncomplete);
                        }
                        read_sites.push(GuardedTailReplacementRead { stmt_idx, kind });
                    }
                    if defs_here > 0 {
                        follow_redefined = true;
                    }
                }
            }
            if read_sites.is_empty() {
                continue;
            }
            bump(StructuringCounter::guarded_tail_exported_binding_count, 1);
            bump(
                StructuringCounter::guarded_tail_replacement_read_count,
                read_sites.len(),
            );
            if !crate::guarded_tail::pure_hir::expr_is_pure_value(rhs) {
                bump(
                    StructuringCounter::guarded_tail_replacement_read_rejected_nonremovable_op_count,
                    read_sites.len(),
                );
                return Err(GuardedTailExecutionRejection::ReplacementIncomplete);
            }
            if middle
                .iter()
                .map(|stmt| crate::guarded_tail_pure::count_var_defs_stmt(stmt, binding_name))
                .sum::<usize>()
                != 1
            {
                bump(
                    StructuringCounter::guarded_tail_replacement_read_rejected_nondominated_count,
                    read_sites.len(),
                );
                return Err(GuardedTailExecutionRejection::ReplacementIncomplete);
            }
            if nondominated_reads > 0 {
                bump(
                    StructuringCounter::guarded_tail_replacement_read_rejected_nondominated_count,
                    read_sites.len() + nondominated_reads,
                );
                return Err(GuardedTailExecutionRejection::ReplacementIncomplete);
            }
            bindings.push(GuardedTailExportedBinding {
                def_stmt_idx,
                binding_name: binding_name.clone(),
                replacement_source: rhs.clone(),
                read_sites,
            });
        }
        Ok(bindings)
    })();
    (result, bumps)
}

/// The scan, and how many follow tails it indexed.
fn scan(middle: &[PreHirStmt], follow_tail: &[PreHirStmt]) -> (Scan, usize) {
    FOLLOW_TAILS_INDEXED.with(|indexed| indexed.set(0));
    let mut bumps = Vec::new();
    let result =
        scan_guarded_tail_exported_bindings(middle, follow_tail, &mut |counter, amount| {
            bumps.push((counter, amount))
        });
    (
        (result, bumps),
        FOLLOW_TAILS_INDEXED.with(std::cell::Cell::get),
    )
}

/// A few statements off the front of a generated body.
fn middle(seed: u64) -> Vec<PreHirStmt> {
    let mut body = any_body(seed.wrapping_mul(31).wrapping_add(7));
    body.truncate(1 + (seed % 5) as usize);
    body
}

fn assigns_a_binding(middle: &[PreHirStmt]) -> bool {
    middle.iter().any(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(_),
                ..
            }
        )
    })
}

/// Indexing the tail only when a binding asks gives the bindings, the
/// rejection and the counter bumps that indexing it first gave, and the tail
/// is indexed exactly when the middle assigns a binding and may fall through.
#[test]
fn the_scan_answers_as_it_did_when_it_indexed_the_tail_first() {
    let (mut exported, mut rejected, mut unasked) = (0, 0, 0);
    for seed in 0..3000u64 {
        let middle = middle(seed);
        let follow_tail = any_body(seed ^ 0x5bd1_e995);
        let (lazy, indexed) = scan(&middle, &follow_tail);
        assert_eq!(lazy, eager_scan(&middle, &follow_tail), "seed {seed}");

        let asks = assigns_a_binding(&middle)
            && !crate::guarded_tail::pure_hir::statement_sequence_always_terminates(&middle);
        assert_eq!(indexed, usize::from(asks), "seed {seed}");
        unasked += usize::from(!asks);
        match &lazy.0 {
            Ok(bindings) => exported += usize::from(!bindings.is_empty()),
            Err(_) => rejected += 1,
        }
    }
    assert!(exported >= 100, "only {exported} scans exported a binding");
    assert!(rejected >= 300, "only {rejected} scans were rejected");
    assert!(unasked >= 600, "only {unasked} scans left the tail unasked");
}

#[test]
fn several_bindings_share_one_index_of_the_tail() {
    let name = |name: &str| PreHirExpr::Var(name.to_string());
    let assign = |lhs: &str, rhs: PreHirExpr| PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(lhs.to_string()),
        rhs,
    };
    let middle = vec![assign("a", name("p")), assign("b", name("q"))];
    let follow_tail = vec![
        assign("t0", name("a")),
        PreHirStmt::Return(Some(name("b")), Default::default()),
    ];

    let ((result, _), indexed) = scan(&middle, &follow_tail);

    assert_eq!(indexed, 1);
    let exported: Vec<(String, Vec<usize>)> = result
        .expect("both bindings are exported")
        .into_iter()
        .map(|binding| {
            (
                binding.binding_name,
                binding
                    .read_sites
                    .iter()
                    .map(|read| read.stmt_idx)
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        exported,
        [("a".to_string(), vec![0]), ("b".to_string(), vec![1])]
    );
}
