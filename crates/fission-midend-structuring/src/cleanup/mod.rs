use crate::HashMap;
use crate::HashSet;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::util::label_cleanup as core_labels;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt, PreHirSwitchCase};

mod goto;
pub mod sink_span;
pub use goto::eliminate_redundant_gotos;

mod tail_dup;
pub use tail_dup::duplicate_terminal_tails;

mod guard_invert;
pub use guard_invert::invert_forward_guard_gotos;

mod join_layout;

/// Dropping statements control cannot reach.
mod unreachable_tail;
pub use unreachable_tail::ProvenNoReturn;

/// Dropping the branch `-fstack-protector` inserted.
mod stack_protector;
pub use join_layout::relocate_jump_only_joins;

/// `protected` labels are never removed by the cleanup passes below even
/// when nothing in `body` textually references them via `Goto` -- see
/// [`cleanup_redundant_labels_protecting`]. Pass `host.lsda_landing_pad_labels()`
/// (empty for the overwhelming majority of functions, which have no C++
/// exception handling at all).
pub fn finalize_structured_body(
    protected: &HashSet<String>,
    body: Vec<PreHirStmt>,
) -> Vec<PreHirStmt> {
    finalize_structured_body_with(protected, body, false)
}

/// [`finalize_structured_body`] for the last layout rounds, which keep code a
/// live `goto` still jumps into rather than deleting it as unreachable.
fn finalize_structured_body_retaining(
    protected: &HashSet<String>,
    body: Vec<PreHirStmt>,
) -> Vec<PreHirStmt> {
    finalize_structured_body_with(protected, body, true)
}

fn finalize_structured_body_with(
    protected: &HashSet<String>,
    mut body: Vec<PreHirStmt>,
    retain_jump_targets: bool,
) -> Vec<PreHirStmt> {
    body = goto::eliminate_redundant_gotos_with(body, retain_jump_targets);
    body = dedupe_structured_region_entry_labels(body);
    // Secondary multi-emit guard (belt-and-suspenders after exclusive emission
    // + TraceDAG virtualization). Prefer graph-native contracts; these only
    // fire when residual still re-hosts absorbed labels.
    body = strip_post_total_infloop_label_residuals(body);
    body = strip_duplicate_label_definitions(body);
    body = cleanup_redundant_labels_protecting(body, protected);
    let referenced = collect_referenced_labels(&body);
    while matches!(body.first(), Some(PreHirStmt::Label(label)) if !referenced.contains(label) && !protected.contains(label))
    {
        body.remove(0);
    }
    body
}

/// Who has the last word on where the blocks of a body stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockLayout {
    /// The cleanup may copy, move and nest blocks to save jumps.
    #[default]
    Open,
    /// The structurer chose every place and a checker accepted them (FCS,
    /// ADR 0038 decision 5). Only jumps, labels and statements that do
    /// nothing are removed.
    Decided,
}

/// Run the builder-free layout cleanup that follows structuring.
///
/// Candidate admission must use the same sequence as the emitted function:
/// terminal-tail duplication and guard/join layout can change goto counts in
/// opposite directions for two otherwise comparable bodies.
pub fn finalize_post_layout_body(
    protected: &HashSet<String>,
    body: Vec<PreHirStmt>,
    layout: BlockLayout,
) -> Vec<PreHirStmt> {
    finalize_post_layout_body_with(protected, body, layout, ProvenNoReturn::NONE)
}

/// [`finalize_post_layout_body`], told which calls never return.
///
/// The `else`-unwrap below fires on an arm that leaves by a non-returning
/// call. On a stripped binary that call is a `sub_XXXX` wrapper around
/// `exit`, which a name list cannot recognize.
pub fn finalize_post_layout_body_with(
    protected: &HashSet<String>,
    body: Vec<PreHirStmt>,
    layout: BlockLayout,
    proven: ProvenNoReturn<'_>,
) -> Vec<PreHirStmt> {
    // Each rewrite can expose the shape another one matches: the finalizer's
    // goto rule and terminal-tail duplication both reshape the layout after
    // guard inversion has already run, and the guards they leave behind used
    // to survive simply because nothing looked again. Repeat until the body
    // stops changing.
    let mut body = body;
    // One duplication budget for the whole function, not one per call. Each
    // round calls the pass twice and there are up to eight rounds, so a
    // budget created inside it bounded nothing: `sshbuf_fromb` reached eleven
    // copies of a four-statement error tail against a binary that has four.
    let mut tail_dup_budget = tail_dup::MAX_DUPLICATED_STMTS;
    for _ in 0..MAX_LAYOUT_ROUNDS {
        let before = crate::count_explicit_gotos(&body);
        let (next, _) = eliminate_nonfallthrough_label_aliases(body, protected);
        let next = match layout {
            BlockLayout::Open => rearrange_blocks(next, protected, &mut tail_dup_budget),
            BlockLayout::Decided => next,
        };
        body = finalize_structured_body_retaining(protected, next);
        if crate::count_explicit_gotos(&body) == before {
            break;
        }
    }
    settle_finished_body(body, protected, proven)
}

/// The rewrites that change where blocks stand, or how often.
fn rearrange_blocks(
    body: Vec<PreHirStmt>,
    protected: &HashSet<String>,
    tail_dup_budget: &mut usize,
) -> Vec<PreHirStmt> {
    let (next, _) = tail_dup::duplicate_terminal_tails_within(body, protected, tail_dup_budget);
    let (next, _) = sink_span::sink_spans_into_if_arms(next, protected);
    let (next, _) = invert_forward_guard_gotos(next, protected);
    let (next, _) = relocate_jump_only_joins(next, protected);
    let next = finalize_structured_body_retaining(protected, next);
    tail_dup::duplicate_terminal_tails_within(next, protected, tail_dup_budget).0
}

/// What the finished layout loses: statements nothing reaches, the check the
/// compiler inserted, and an `else` around code that needs none.
///
/// Once, after the loop has settled, never inside it. The rewrites above
/// read the shape of the body they are given, and a tail this removes is
/// one of the shapes they read: taking it away mid-fixpoint changed what
/// the next round matched and cost a `select` that the diamond-join tests
/// pin. Reachability is a property of the finished body, so this is the
/// right place to decide it.
fn settle_finished_body(
    body: Vec<PreHirStmt>,
    protected: &HashSet<String>,
    proven: ProvenNoReturn<'_>,
) -> Vec<PreHirStmt> {
    let mut referenced = collect_referenced_label_counts(&body);
    // Landing-pad labels are live entries with no textual `Goto` in the body;
    // treat them as referenced so unreachable-tail trimming preserves them and
    // the handler body that follows a `return` or diverging call.
    for label in protected {
        referenced.entry(label.clone()).or_insert(1);
    }
    let (body, _) = unreachable_tail::drop_unreachable_tails(
        body,
        &referenced,
        // A callee the fixpoint proved keeps the `return` behind it, as it
        // always has; only a proof about the call itself ends the path here.
        ProvenNoReturn {
            call_site: proven.call_site,
            ..ProvenNoReturn::NONE
        },
    );
    // The check `-fstack-protector` inserted is not in the source, but every
    // rewrite in the loop should see the body the compiler actually produced,
    // so it goes here. It goes before the `else` unwrap, though: that pass
    // reads "this arm ends in a call that never returns", and the handler
    // call is one. Left in, it unwraps an `else` the source wrote as one.
    let (body, _) = stack_protector::drop_stack_protector_guards(body);
    // After the dead tail is gone, and not before: an `else` is only
    // unwrappable once the `then` arm's real last statement is visible.
    let (body, _) = unreachable_tail::unwrap_else_after_diverging_then_with(body, proven);
    body
}

/// How many times the layout group may be repeated before giving up on a
/// fixpoint. Each round is cheap relative to structuring itself, and the
/// count only ever falls, so this bounds a pathological body rather than a
/// normal one.
const MAX_LAYOUT_ROUNDS: usize = 8;

/// Remove `Label(alias); Goto(target)` from a sequential list when its
/// preceding sibling proves that ordinary control cannot fall into `alias`.
/// Goto rewriting is function-wide because C labels are function-scoped.
pub fn eliminate_nonfallthrough_label_aliases(
    mut body: Vec<PreHirStmt>,
    protected: &HashSet<String>,
) -> (Vec<PreHirStmt>, usize) {
    let mut definition_counts = HashMap::default();
    collect_defined_label_counts_in(&body, &mut definition_counts);
    if definition_counts.is_empty() {
        return (body, 0);
    }

    let mut aliases = HashMap::default();
    collect_nonfallthrough_label_aliases(&body, protected, &definition_counts, &mut aliases);
    if aliases.is_empty() {
        return (body, 0);
    }

    let discovered = aliases.clone();
    aliases.retain(|alias, _| !alias_chain_is_cyclic(alias, &discovered));
    if aliases.is_empty() {
        return (body, 0);
    }

    remove_nonfallthrough_alias_segments_in_place(&mut body, &aliases);
    let rewritten_count = aliases.len();
    (rewrite_stmt_labels(body, &aliases), rewritten_count)
}

fn collect_defined_label_counts_in(stmts: &[PreHirStmt], counts: &mut HashMap<String, usize>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(label) => *counts.entry(label.clone()).or_insert(0) += 1,
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_defined_label_counts_in(body, counts),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_defined_label_counts_in(then_body, counts);
                collect_defined_label_counts_in(else_body, counts);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_defined_label_counts_in(&case.body, counts);
                }
                collect_defined_label_counts_in(default, counts);
            }
            _ => {}
        }
    }
}

fn collect_nonfallthrough_label_aliases(
    stmts: &[PreHirStmt],
    protected: &HashSet<String>,
    definition_counts: &HashMap<String, usize>,
    aliases: &mut HashMap<String, String>,
) {
    for window in stmts.windows(3) {
        let [previous, PreHirStmt::Label(alias), PreHirStmt::Goto(target)] = window else {
            continue;
        };
        if is_total_transfer(previous)
            && alias != target
            && !protected.contains(alias)
            && definition_counts.get(alias) == Some(&1)
            && definition_counts.contains_key(target)
        {
            aliases.insert(alias.clone(), target.clone());
        }
    }

    for stmt in stmts {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                collect_nonfallthrough_label_aliases(body, protected, definition_counts, aliases)
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_nonfallthrough_label_aliases(
                    then_body,
                    protected,
                    definition_counts,
                    aliases,
                );
                collect_nonfallthrough_label_aliases(
                    else_body,
                    protected,
                    definition_counts,
                    aliases,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_nonfallthrough_label_aliases(
                        &case.body,
                        protected,
                        definition_counts,
                        aliases,
                    );
                }
                collect_nonfallthrough_label_aliases(
                    default,
                    protected,
                    definition_counts,
                    aliases,
                );
            }
            _ => {}
        }
    }
}

fn is_total_transfer(stmt: &PreHirStmt) -> bool {
    matches!(
        stmt,
        PreHirStmt::Return(_, _) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue
    )
}

fn alias_chain_is_cyclic(start: &str, aliases: &HashMap<String, String>) -> bool {
    let mut current = start;
    let mut seen: HashSet<&str> = HashSet::default();
    while let Some(next) = aliases.get(current) {
        if !seen.insert(current) {
            return true;
        }
        current = next;
    }
    false
}

fn remove_nonfallthrough_alias_segments_in_place(
    stmts: &mut Vec<PreHirStmt>,
    aliases: &HashMap<String, String>,
) {
    let mut idx = 0usize;
    while idx < stmts.len() {
        if let (Some(PreHirStmt::Label(alias)), Some(PreHirStmt::Goto(target))) =
            (stmts.get(idx), stmts.get(idx + 1))
        {
            if aliases.get(alias) == Some(target) {
                stmts.drain(idx..idx + 2);
                continue;
            }
        }

        match &mut stmts[idx] {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. }
                if !body.is_empty() =>
            {
                remove_nonfallthrough_alias_segments_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    aliases,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if !then_body.is_empty() {
                    remove_nonfallthrough_alias_segments_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                        aliases,
                    );
                }
                if !else_body.is_empty() {
                    remove_nonfallthrough_alias_segments_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                        aliases,
                    );
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    if !case.body.is_empty() {
                        remove_nonfallthrough_alias_segments_in_place(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                            aliases,
                        );
                    }
                }
                if !default.is_empty() {
                    remove_nonfallthrough_alias_segments_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        aliases,
                    );
                }
            }
            _ => {}
        }
        idx += 1;
    }
}

/// C labels are function-scoped. Keep the first `Label(L)` and drop later
/// definitions of the same name (multi-emit of the same CFG block header).
pub fn strip_duplicate_label_definitions(mut body: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    let mut seen = HashSet::default();
    strip_duplicate_label_definitions_in_place(&mut body, &mut seen);
    body
}

fn strip_duplicate_label_definitions_in_place(
    stmts: &mut Vec<PreHirStmt>,
    seen: &mut HashSet<String>,
) {
    let mut i = 0;
    while i < stmts.len() {
        match &mut stmts[i] {
            PreHirStmt::Label(label) => {
                if !seen.insert(label.clone()) {
                    stmts.remove(i);
                    continue;
                }
            }
            PreHirStmt::Block(body) if !body.is_empty() => {
                strip_duplicate_label_definitions_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    seen,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if !then_body.is_empty() {
                    strip_duplicate_label_definitions_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                        seen,
                    );
                }
                if !else_body.is_empty() {
                    strip_duplicate_label_definitions_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                        seen,
                    );
                }
            }
            PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. }
                if !body.is_empty() =>
            {
                strip_duplicate_label_definitions_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    seen,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    if !case.body.is_empty() {
                        strip_duplicate_label_definitions_in_place(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                            seen,
                        );
                    }
                }
                if !default.is_empty() {
                    strip_duplicate_label_definitions_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        seen,
                    );
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// After `while (1) { …; if (c) break; else continue; }` (total exit), drop
/// following siblings that only re-host labels already defined inside that
/// while — classic multi-emit of nested loop bodies after the outer infloop
/// already absorbed them.
pub fn strip_post_total_infloop_label_residuals(mut body: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    strip_post_total_infloop_label_residuals_in_place(&mut body);
    body
}

fn strip_post_total_infloop_label_residuals_in_place(stmts: &mut Vec<PreHirStmt>) {
    let mut i = 0;
    while i < stmts.len() {
        // Recurse into nested compounds first.
        match &mut stmts[i] {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. }
                if !body.is_empty() =>
            {
                strip_post_total_infloop_label_residuals_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if !then_body.is_empty() {
                    strip_post_total_infloop_label_residuals_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    );
                }
                if !else_body.is_empty() {
                    strip_post_total_infloop_label_residuals_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    );
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    if !case.body.is_empty() {
                        strip_post_total_infloop_label_residuals_in_place(std::rc::Rc::<
                            Vec<PreHirStmt>,
                        >::make_mut(
                            &mut case.body
                        ));
                    }
                }
                if !default.is_empty() {
                    strip_post_total_infloop_label_residuals_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    );
                }
            }
            _ => {}
        }

        if let PreHirStmt::While { cond, body, .. } = &stmts[i] {
            if is_constant_true_cond(cond) && while_body_ends_with_total_break_continue(body) {
                let inner_labels = collect_defined_labels(body);
                if !inner_labels.is_empty() {
                    if let Some(end) =
                        residual_suffix_end_after_total_infloop(stmts, i + 1, &inner_labels)
                    {
                        stmts.drain(i + 1..end);
                    }
                }
            }
        }
        i += 1;
    }
}

/// Largest `from..end` suffix (stopping before Return) whose only label traffic
/// is to `allowed`. Includes unlabeled multi-emitted compute (do-while bodies)
/// when later gotos re-enter the absorbed region.
fn residual_suffix_end_after_total_infloop(
    stmts: &[PreHirStmt],
    from: usize,
    allowed: &HashSet<String>,
) -> Option<usize> {
    if from >= stmts.len() {
        return None;
    }
    let mut end = from;
    while end < stmts.len() {
        if matches!(stmts[end], PreHirStmt::Return(_, _)) {
            break;
        }
        end += 1;
    }
    if end == from {
        return None;
    }
    let suffix = &stmts[from..end];
    let mut defined = HashSet::default();
    let mut gotos = HashSet::default();
    collect_defined_labels_in(suffix, &mut defined);
    collect_goto_targets_in(suffix, &mut gotos);
    if !defined.is_subset(allowed) || !gotos.is_subset(allowed) {
        return None;
    }
    // Require some re-entry into the absorbed region; bare assigns after a loop
    // are not residual multi-emit.
    if defined.is_empty() && gotos.is_empty() {
        return None;
    }
    if !defined.is_empty() && !defined.is_subset(allowed) {
        return None;
    }
    // Prefer evidence of jumping back into the region, or re-defining its labels.
    if gotos.is_empty() && defined.is_disjoint(allowed) {
        return None;
    }
    Some(end)
}

fn is_constant_true_cond(cond: &PreHirExpr) -> bool {
    matches!(
        cond,
        PreHirExpr::Const(v, _) if *v != 0
    )
}

/// Last meaningful control at the end of a while body is `if (…) break; else continue`
/// or the reverse (possibly after trailing labels).
fn while_body_ends_with_total_break_continue(body: &[PreHirStmt]) -> bool {
    let Some(last) = body
        .iter()
        .rev()
        .find(|s| !matches!(s, PreHirStmt::Label(_)))
    else {
        return false;
    };
    match last {
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            let then_bc = is_solo_break_or_continue(then_body);
            let else_bc = is_solo_break_or_continue(else_body);
            // One arm break, the other continue — no fall-through past the loop.
            matches!(
                (then_bc, else_bc),
                (Some(true), Some(false)) | (Some(false), Some(true))
            )
        }
        _ => false,
    }
}

/// `Some(true)` = only Break, `Some(false)` = only Continue, `None` = other.
fn is_solo_break_or_continue(body: &[PreHirStmt]) -> Option<bool> {
    let meaningful: Vec<&PreHirStmt> = body
        .iter()
        .filter(|s| !matches!(s, PreHirStmt::Label(_)))
        .collect();
    if meaningful.len() != 1 {
        return None;
    }
    match meaningful[0] {
        PreHirStmt::Break => Some(true),
        PreHirStmt::Continue => Some(false),
        _ => None,
    }
}

/// Labels already defined in a structured region body (for exclusive emission).
pub fn collect_defined_labels(stmts: &[PreHirStmt]) -> HashSet<String> {
    let mut out = HashSet::default();
    collect_defined_labels_in(stmts, &mut out);
    out
}

fn collect_defined_labels_in(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(l) => {
                out.insert(l.clone());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_defined_labels_in(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_defined_labels_in(then_body, out);
                collect_defined_labels_in(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_defined_labels_in(&case.body, out);
                }
                collect_defined_labels_in(default, out);
            }
            _ => {}
        }
    }
}

fn collect_goto_targets_in(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Goto(l) => {
                out.insert(l.clone());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_goto_targets_in(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_goto_targets_in(then_body, out);
                collect_goto_targets_in(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_goto_targets_in(&case.body, out);
                }
                collect_goto_targets_in(default, out);
            }
            _ => {}
        }
    }
}

/// Like [`cleanup_redundant_labels`], but additionally protects every label
/// in `protected` from removal even when nothing in `body` textually
/// references it via `Goto` -- for labels reachable only via an edge with
/// no `PreHirStmt` representation at all (see
/// `StructuringHost::lsda_landing_pad_labels`). Ordinary label cleanup
/// (`referenced.contains`) is exactly right for real dead labels; it just
/// has no way to know a C++ exception landing pad's label is a live entry
/// point when nothing in the text ever does `Goto` to it.
pub fn cleanup_redundant_labels_protecting(
    body: Vec<PreHirStmt>,
    protected: &HashSet<String>,
) -> Vec<PreHirStmt> {
    if protected.is_empty() {
        return cleanup_redundant_labels(body, None);
    }
    let mut referenced = core_labels::collect_referenced_labels(&body);
    referenced.extend(protected.iter().cloned());
    cleanup_redundant_labels(body, Some(&referenced))
}

/// Remove duplicate block labels emitted both outside and inside a structured region
/// (e.g. `Label(L); while (1) { Label(L); ... }`). Keeps the inner declaration so
/// loop back-edges and continue lowering remain anchored on the region body.
pub fn dedupe_structured_region_entry_labels(mut body: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    dedupe_structured_region_entry_labels_in_place(&mut body);
    body
}

fn first_meaningful_label(stmts: &[PreHirStmt]) -> Option<&str> {
    stmts.iter().find_map(|stmt| {
        if let PreHirStmt::Label(label) = stmt {
            Some(label.as_str())
        } else {
            None
        }
    })
}

fn dedupe_structured_region_entry_labels_in_place(stmts: &mut Vec<PreHirStmt>) {
    let mut i = 0;
    while i < stmts.len() {
        if i + 1 < stmts.len()
            && matches!(
                stmts[i + 1],
                PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. }
            )
            && let PreHirStmt::Label(outer) = &stmts[i]
        {
            let outer = outer.clone();
            let inner_matches = match &mut stmts[i + 1] {
                PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. } => {
                    if !body.is_empty() {
                        dedupe_structured_region_entry_labels_in_place(std::rc::Rc::<
                            Vec<PreHirStmt>,
                        >::make_mut(
                            body
                        ));
                    }
                    first_meaningful_label(body) == Some(outer.as_str())
                }
                _ => false,
            };
            if inner_matches {
                stmts.remove(i);
                continue;
            }
        }
        dedupe_structured_region_entry_labels_stmt(&mut stmts[i]);
        i += 1;
    }
}

fn dedupe_structured_region_entry_labels_stmt(stmt: &mut PreHirStmt) {
    match stmt {
        PreHirStmt::Block(body) => {
            if !body.is_empty() {
                dedupe_structured_region_entry_labels_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                );
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            if !then_body.is_empty() {
                dedupe_structured_region_entry_labels_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                );
            }
            if !else_body.is_empty() {
                dedupe_structured_region_entry_labels_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                );
            }
        }
        PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            if !body.is_empty() {
                dedupe_structured_region_entry_labels_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                );
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases.iter_mut() {
                if case.body.len() >= 2
                    && matches!(
                        case.body[1],
                        PreHirStmt::While { .. }
                            | PreHirStmt::DoWhile { .. }
                            | PreHirStmt::For { .. }
                    )
                    && let PreHirStmt::Label(outer) = &case.body[0]
                {
                    let outer = outer.clone();
                    let inner_matches =
                        match &mut std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body)[1] {
                            PreHirStmt::While { body, .. }
                            | PreHirStmt::DoWhile { body, .. }
                            | PreHirStmt::For { body, .. } => {
                                if !body.is_empty() {
                                    dedupe_structured_region_entry_labels_in_place(std::rc::Rc::<
                                        Vec<PreHirStmt>,
                                    >::make_mut(
                                        body
                                    ));
                                }
                                first_meaningful_label(body) == Some(outer.as_str())
                            }
                            _ => false,
                        };
                    if inner_matches {
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body).remove(0);
                    }
                }
                if !case.body.is_empty() {
                    dedupe_structured_region_entry_labels_in_place(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    );
                }
            }
            if !default.is_empty() {
                dedupe_structured_region_entry_labels_in_place(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                );
            }
        }
        _ => {}
    }
}

/// True when `child_body` is a single loop whose body already begins with `label`.
pub fn child_body_has_entry_label(child_body: &[PreHirStmt], label: &str) -> bool {
    child_body.iter().any(|stmt| match stmt {
        PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => first_meaningful_label(body) == Some(label),
        _ => false,
    })
}

/// Returns true if the body contains any `Goto(label)` whose corresponding
/// `Label(label)` is absent from the body.  Such "orphan" gotos indicate
/// a structuring failure where a back-edge or cross-edge target was referenced
/// but the emitter never placed the matching label statement.
pub fn has_orphan_goto_labels(body: &[PreHirStmt]) -> bool {
    !orphan_goto_labels(body).is_empty()
}

/// Label names referenced by `Goto` but absent from any `Label` declaration in `body`.
pub fn orphan_goto_labels(body: &[PreHirStmt]) -> Vec<String> {
    let goto_targets = collect_referenced_labels(body);
    if goto_targets.is_empty() {
        return Vec::new();
    }
    let declared = collect_declared_labels(body);
    let mut orphans: Vec<String> = goto_targets
        .into_iter()
        .filter(|label| !declared.contains(label))
        .collect();
    orphans.sort();
    orphans
}

/// Collects the set of label names that are *declared* (i.e. `Label(name)`)
/// anywhere in the body, recursing into nested statement blocks.
fn collect_declared_labels(body: &[PreHirStmt]) -> HashSet<String> {
    let mut declared = HashSet::default();
    for stmt in body {
        collect_stmt_declared_labels(stmt, &mut declared);
    }
    declared
}

fn collect_stmt_declared_labels(stmt: &PreHirStmt, declared: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Label(label) => {
            declared.insert(label.clone());
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for s in body.iter() {
                collect_stmt_declared_labels(s, declared);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for s in case.body.iter() {
                    collect_stmt_declared_labels(s, declared);
                }
            }
            for s in default.iter() {
                collect_stmt_declared_labels(s, declared);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for s in then_body.iter() {
                collect_stmt_declared_labels(s, declared);
            }
            for s in else_body.iter() {
                collect_stmt_declared_labels(s, declared);
            }
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

// ---------------------------------------------------------------------------
// Existing label-cleanup utilities
// ---------------------------------------------------------------------------

pub fn cleanup_redundant_labels(
    body: Vec<PreHirStmt>,
    global_refs: Option<&std::collections::HashSet<String>>,
) -> Vec<PreHirStmt> {
    core_labels::cleanup_redundant_labels(body, global_refs)
}

pub fn normalize_guarded_tail_layout(
    body: Vec<PreHirStmt>,
    protected: &HashSet<String>,
) -> (Vec<PreHirStmt>, usize) {
    let cleaned = cleanup_redundant_labels_protecting(body, protected);
    let (canonicalized, rewritten_aliases) = canonicalize_top_level_forward_label_aliases(cleaned);
    let cleaned = cleanup_redundant_labels_protecting(canonicalized, protected);
    (cleaned, rewritten_aliases)
}

pub fn canonicalize_top_level_forward_label_aliases(
    body: Vec<PreHirStmt>,
) -> (Vec<PreHirStmt>, usize) {
    let (aliases, alias_ranges) = top_level_forward_label_aliases_with_ranges(&body);
    if aliases.is_empty() {
        return (body, 0);
    }

    let rewritten = rewrite_stmt_labels(body, &aliases);
    let mut out = Vec::with_capacity(rewritten.len());
    let mut range_idx = 0usize;

    for (idx, stmt) in rewritten.into_iter().enumerate() {
        while range_idx < alias_ranges.len() && alias_ranges[range_idx].1 <= idx {
            range_idx += 1;
        }
        if range_idx < alias_ranges.len() {
            let (start, end) = alias_ranges[range_idx];
            if idx >= start && idx < end {
                continue;
            }
        }
        out.push(stmt);
    }

    (out, aliases.len())
}

fn top_level_forward_label_aliases_with_ranges(
    body: &[PreHirStmt],
) -> (HashMap<String, String>, Vec<(usize, usize)>) {
    let mut aliases = HashMap::default();
    let mut ranges = Vec::new();
    let mut idx = 0usize;
    while idx < body.len() {
        let PreHirStmt::Label(alias_label) = &body[idx] else {
            idx += 1;
            continue;
        };
        let next_label_idx =
            (idx + 1..body.len()).find(|pos| matches!(body[*pos], PreHirStmt::Label(_)));
        let Some(next_label_idx) = next_label_idx else {
            idx += 1;
            continue;
        };
        let PreHirStmt::Label(next_label) = &body[next_label_idx] else {
            unreachable!();
        };
        if is_top_level_forward_alias_segment(&body[idx + 1..next_label_idx], next_label) {
            aliases.insert(alias_label.clone(), next_label.clone());
            ranges.push((idx, next_label_idx));
        }
        idx = next_label_idx;
    }
    (aliases, ranges)
}

fn is_top_level_forward_alias_segment(segment: &[PreHirStmt], next_label: &str) -> bool {
    let mut saw_forward_goto = false;
    for stmt in segment {
        if is_ignorable_discovery_stmt(stmt) {
            continue;
        }
        match stmt {
            PreHirStmt::Goto(label) if !saw_forward_goto && label == next_label => {
                saw_forward_goto = true;
            }
            _ => return false,
        }
    }
    saw_forward_goto
}

fn adjacent_label_aliases(body: &[PreHirStmt]) -> HashMap<String, String> {
    let mut aliases = HashMap::default();
    let mut idx = 0usize;
    while idx < body.len() {
        let PreHirStmt::Label(_) = &body[idx] else {
            idx += 1;
            continue;
        };
        let start = idx;
        while idx + 1 < body.len() && matches!(body[idx + 1], PreHirStmt::Label(_)) {
            idx += 1;
        }
        if idx > start {
            let PreHirStmt::Label(canonical) = &body[idx] else {
                unreachable!();
            };
            for alias_idx in start..idx {
                let PreHirStmt::Label(alias) = &body[alias_idx] else {
                    unreachable!();
                };
                aliases.insert(alias.clone(), canonical.clone());
            }
        }
        idx += 1;
    }
    aliases
}

fn canonicalize_label(label: &str, aliases: &HashMap<String, String>) -> String {
    let mut current = label.to_string();
    let mut seen = HashSet::default();
    while let Some(next) = aliases.get(&current) {
        if !seen.insert(current.clone()) {
            break;
        }
        current = next.clone();
    }
    current
}

fn rewrite_stmt_labels(
    body: Vec<PreHirStmt>,
    aliases: &HashMap<String, String>,
) -> Vec<PreHirStmt> {
    body.into_iter()
        .map(|stmt| rewrite_stmt_label(stmt, aliases))
        .collect()
}

fn rewrite_stmt_label(stmt: PreHirStmt, aliases: &HashMap<String, String>) -> PreHirStmt {
    match stmt {
        PreHirStmt::Block(body) => PreHirStmt::Block(std::rc::Rc::new(rewrite_stmt_labels(
            std::rc::Rc::unwrap_or_clone(body),
            aliases,
        ))),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            origin,
        } => PreHirStmt::Switch {
            origin,
            expr,
            cases: cases
                .into_iter()
                .map(|case| PreHirSwitchCase {
                    values: case.values,
                    body: std::rc::Rc::new(rewrite_stmt_labels(
                        std::rc::Rc::unwrap_or_clone(case.body),
                        aliases,
                    )),
                })
                .collect(),
            default: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(default),
                aliases,
            )),
        },
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } => PreHirStmt::If {
            origin,
            cond,
            then_body: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(then_body),
                aliases,
            )),
            else_body: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(else_body),
                aliases,
            )),
        },
        PreHirStmt::While { cond, body, origin } => PreHirStmt::While {
            origin,
            cond,
            body: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(body),
                aliases,
            )),
        },
        PreHirStmt::DoWhile { body, cond, origin } => PreHirStmt::DoWhile {
            origin,
            body: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(body),
                aliases,
            )),
            cond,
        },
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            origin,
        } => PreHirStmt::For {
            origin,
            init: init.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            cond,
            update: update.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            body: std::rc::Rc::new(rewrite_stmt_labels(
                std::rc::Rc::unwrap_or_clone(body),
                aliases,
            )),
        },
        PreHirStmt::Label(label) => PreHirStmt::Label(canonicalize_label(&label, aliases)),
        PreHirStmt::Goto(label) => PreHirStmt::Goto(canonicalize_label(&label, aliases)),
        other => other,
    }
}

pub(crate) fn collect_referenced_labels(body: &[PreHirStmt]) -> HashSet<String> {
    let mut referenced = HashSet::default();
    for stmt in body {
        collect_stmt_referenced_labels(stmt, &mut referenced);
    }
    referenced
}

pub fn collect_referenced_label_counts(body: &[PreHirStmt]) -> HashMap<String, usize> {
    let mut counts = HashMap::default();
    for stmt in body {
        collect_stmt_referenced_label_counts(stmt, &mut counts);
    }
    counts
}

fn collect_stmt_referenced_labels(stmt: &PreHirStmt, referenced: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for stmt in body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in case.body.iter() {
                    collect_stmt_referenced_labels(stmt, referenced);
                }
            }
            for stmt in default.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
            for stmt in else_body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::Goto(label) => {
            referenced.insert(label.clone());
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn collect_stmt_referenced_label_counts(stmt: &PreHirStmt, counts: &mut HashMap<String, usize>) {
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for stmt in body.iter() {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in case.body.iter() {
                    collect_stmt_referenced_label_counts(stmt, counts);
                }
            }
            for stmt in default.iter() {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body.iter() {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
            for stmt in else_body.iter() {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        PreHirStmt::Goto(label) => {
            *counts.entry(label.clone()).or_insert(0) += 1;
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

pub fn single_goto_target(body: &[PreHirStmt]) -> Option<&str> {
    match body {
        [PreHirStmt::Goto(label)] => Some(label.as_str()),
        _ => None,
    }
}

pub fn has_top_level_label(body: &[PreHirStmt]) -> bool {
    body.iter().any(|stmt| matches!(stmt, PreHirStmt::Label(_)))
}

pub fn is_ignorable_discovery_stmt(stmt: &PreHirStmt) -> bool {
    matches!(stmt, PreHirStmt::Label(_))
        || matches!(stmt, PreHirStmt::Block(body) if body.is_empty())
}

pub fn trim_ignorable_stmt_bounds(body: &[PreHirStmt]) -> Option<(usize, usize)> {
    let start = body
        .iter()
        .position(|stmt| !is_ignorable_discovery_stmt(stmt))?;
    let end = body
        .iter()
        .rposition(|stmt| !is_ignorable_discovery_stmt(stmt))
        .unwrap_or(start);
    Some((start, end + 1))
}

pub fn has_non_ignorable_payload(body: &[PreHirStmt]) -> bool {
    trim_ignorable_stmt_bounds(body).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::*;

    use super::*;

    fn goto_if(cond: &str, label: &str) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: vec![PreHirStmt::Goto(label.to_string())].into(),
            else_body: Vec::new().into(),
        }
    }

    fn call(name: &str) -> PreHirStmt {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: name.to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    }

    /// `if (c) goto L; L: rest` runs `rest` on both paths -- when the goto is
    /// the only way to `L`, drop both the no-op jump and label and keep `rest`.
    #[test]
    fn a_noop_guard_goto_to_the_next_label_drops_both_when_it_is_the_only_reference() {
        let body = vec![
            goto_if("c", "L"),
            PreHirStmt::Label("L".to_string()),
            call("rest"),
        ];
        let out = eliminate_redundant_gotos(body);
        assert!(
            !collect_defined_labels(&out).contains("L"),
            "the only jump to L is gone, so is L: {out:?}"
        );
        assert_eq!(out, vec![call("rest")]);
    }

    #[test]
    fn guard_clause_promotion_does_not_drop_tail_after_empty_arm() {
        let body = vec![
            goto_if("c", "L"),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("d".to_string()),
                then_body: Vec::new().into(),
                else_body: vec![PreHirStmt::Return(None, Default::default())].into(),
            },
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    42,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            ),
        ];
        let out = eliminate_redundant_gotos(body);
        assert!(
            matches!(out.last(), Some(PreHirStmt::Return(Some(_), _))),
            "tail return reachable via empty then_body must remain in sequence: {out:?}"
        );
    }

    /// Another jump to `L` -- here inside a loop that comes after the label --
    /// still needs `L` to exist and to stand before `rest`.
    #[test]
    fn a_guard_goto_is_not_inverted_while_another_goto_still_targets_the_label() {
        let body = vec![
            goto_if("c", "L"),
            PreHirStmt::Label("L".to_string()),
            call("rest"),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("again".to_string()),
                body: vec![goto_if("d", "L")].into(),
            },
        ];
        let out = eliminate_redundant_gotos(body);
        let referenced = collect_referenced_labels(&out);
        let defined = collect_defined_labels(&out);
        let dangling: Vec<_> = referenced.difference(&defined).collect();
        assert!(
            dangling.is_empty(),
            "goto to a label that no longer exists: {dangling:?} in {out:?}"
        );
    }

    #[test]
    fn nonfallthrough_aliases_retarget_function_scoped_gotos() {
        for transfer in [
            PreHirStmt::Return(None, Default::default()),
            PreHirStmt::Goto("escape".to_string()),
            PreHirStmt::Break,
            PreHirStmt::Continue,
        ] {
            let body = vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_string()),
                    then_body: vec![PreHirStmt::Goto("alias".to_string())].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Const(1, NirType::Bool),
                    body: vec![
                        transfer,
                        PreHirStmt::Label("alias".to_string()),
                        PreHirStmt::Goto("target".to_string()),
                    ]
                    .into(),
                },
                PreHirStmt::Label("escape".to_string()),
                PreHirStmt::Label("target".to_string()),
                PreHirStmt::Return(None, Default::default()),
            ];

            let (rewritten, count) =
                eliminate_nonfallthrough_label_aliases(body, &HashSet::default());
            assert_eq!(count, 1);
            let PreHirStmt::If { then_body, .. } = &rewritten[0] else {
                panic!("expected if: {rewritten:?}");
            };
            assert_eq!(**then_body, vec![PreHirStmt::Goto("target".to_string())]);
            let PreHirStmt::While { body, .. } = &rewritten[1] else {
                panic!("expected while: {rewritten:?}");
            };
            assert_eq!(body.len(), 1, "alias pair should be removed: {rewritten:?}");
        }
    }

    #[test]
    fn nonfallthrough_aliases_keep_protected_and_unproven_shapes() {
        let cases = [
            vec![
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("protected".to_string()),
                PreHirStmt::Goto("target".to_string()),
                PreHirStmt::Label("target".to_string()),
            ],
            vec![
                PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                PreHirStmt::Label("fallthrough".to_string()),
                PreHirStmt::Goto("target".to_string()),
                PreHirStmt::Label("target".to_string()),
            ],
            vec![
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("duplicate".to_string()),
                PreHirStmt::Goto("target".to_string()),
                PreHirStmt::Label("duplicate".to_string()),
                PreHirStmt::Label("target".to_string()),
            ],
            vec![
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("undefined".to_string()),
                PreHirStmt::Goto("missing".to_string()),
            ],
            vec![
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("self_alias".to_string()),
                PreHirStmt::Goto("self_alias".to_string()),
            ],
            vec![
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("cycle_a".to_string()),
                PreHirStmt::Goto("cycle_b".to_string()),
                PreHirStmt::Return(None, Default::default()),
                PreHirStmt::Label("cycle_b".to_string()),
                PreHirStmt::Goto("cycle_a".to_string()),
            ],
        ];
        let protected = HashSet::from_iter(["protected".to_string()]);

        for body in cases {
            let (rewritten, count) =
                eliminate_nonfallthrough_label_aliases(body.clone(), &protected);
            assert_eq!(count, 0, "unexpected alias admission: {body:?}");
            assert_eq!(rewritten, body);
        }
    }

    #[test]
    fn goto_elim_removes_empty_jump_before_label() {
        let stmts = vec![
            PreHirStmt::Goto("exit".to_string()),
            PreHirStmt::Label("exit".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let result = eliminate_redundant_gotos(stmts);
        assert_eq!(
            result,
            vec![
                PreHirStmt::Label("exit".to_string()),
                PreHirStmt::Return(None, Default::default())
            ]
        );
    }

    #[test]
    fn goto_elim_removes_nested_block_fallthrough_to_enclosing_label() {
        let stmts = vec![
            PreHirStmt::Block(
                vec![
                    PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                    PreHirStmt::Goto("join".to_string()),
                ]
                .into(),
            ),
            PreHirStmt::Label("join".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = eliminate_redundant_gotos(stmts);
        let PreHirStmt::Block(body) = &result[0] else {
            panic!("expected nested block: {result:?}");
        };
        assert_eq!(
            **body,
            vec![PreHirStmt::Expr(
                PreHirExpr::Var("work".to_string()),
                Default::default()
            )]
        );
    }

    #[test]
    fn goto_elim_removes_if_arm_fallthrough_to_enclosing_label() {
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("join".to_string())].into(),
                else_body: vec![
                    PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                    PreHirStmt::Goto("join".to_string()),
                ]
                .into(),
            },
            PreHirStmt::Label("join".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = eliminate_redundant_gotos(stmts);
        let PreHirStmt::If {
            then_body,
            else_body,
            ..
        } = &result[0]
        else {
            panic!("expected if: {result:?}");
        };
        assert!(then_body.is_empty());
        assert_eq!(
            **else_body,
            vec![PreHirStmt::Expr(
                PreHirExpr::Var("work".to_string()),
                Default::default()
            )]
        );
    }

    /// `goto end; <loop that defines "inner">; end:` with a `goto inner` in a
    /// different statement. The loop is skipped by the first goto, but control
    /// can still enter it through the other jump, so it is not dead. The
    /// unreachable-tail rule used to stop dropping only at a top-level label
    /// and deleted the whole loop, taking `inner` with it.
    fn skipped_loop_that_defines_a_jump_target(jump_from_outside: bool) -> Vec<PreHirStmt> {
        let mut stmts = Vec::new();
        if jump_from_outside {
            stmts.push(PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("inner".to_string())].into(),
                else_body: vec![].into(),
            });
        }
        stmts.extend([
            PreHirStmt::Goto("end".to_string()),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![
                    PreHirStmt::Label("inner".to_string()),
                    PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                ]
                .into(),
            },
            PreHirStmt::Label("end".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ]);
        stmts
    }

    #[test]
    fn goto_elim_keeps_skipped_statement_that_defines_a_label_jumped_to_elsewhere() {
        let result = goto::eliminate_redundant_gotos_with(
            skipped_loop_that_defines_a_jump_target(true),
            true,
        );

        let defined = collect_defined_labels(&result);
        let referenced = collect_referenced_label_counts(&result);
        for label in referenced.keys() {
            assert!(
                defined.contains(label),
                "goto target {label:?} lost its label: {result:?}"
            );
        }
    }

    /// Outside the final layout rounds the rule is unchanged: skipped code is
    /// dropped even when a goto still names a label inside it.
    #[test]
    fn goto_elim_outside_the_final_rounds_still_drops_skipped_code() {
        let result = eliminate_redundant_gotos(skipped_loop_that_defines_a_jump_target(true));
        assert!(
            !result
                .iter()
                .any(|stmt| matches!(stmt, PreHirStmt::While { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn goto_elim_still_drops_skipped_statement_nothing_jumps_into() {
        // Positive control: with no jump into the loop it really is dead and
        // must still go, so the fix cannot pass by keeping everything.
        let result = goto::eliminate_redundant_gotos_with(
            skipped_loop_that_defines_a_jump_target(false),
            true,
        );

        assert!(
            !format!("{result:?}").contains("While"),
            "dead loop should have been removed: {result:?}"
        );
    }

    #[test]
    fn goto_elim_drops_skipped_statements_that_only_jump_to_each_other() {
        // Two skipped loops, each jumping into the other. Nothing reachable
        // refers to either label, so the whole run is dead and must go.
        // Counting references over the whole function treated each loop's
        // `goto` as an outside reference to the other loop and kept both.
        let loop_with = |defines: &str, jumps_to: &str| PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: vec![
                PreHirStmt::Label(defines.to_string()),
                PreHirStmt::Goto(jumps_to.to_string()),
            ]
            .into(),
        };
        let stmts = vec![
            PreHirStmt::Goto("end".to_string()),
            loop_with("a", "b"),
            loop_with("b", "a"),
            PreHirStmt::Label("end".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = goto::eliminate_redundant_gotos_with(stmts, true);

        assert!(
            !format!("{result:?}").contains("While"),
            "mutually-referencing dead loops should have been removed: {result:?}"
        );
    }

    #[test]
    fn goto_elim_keeps_an_earlier_skipped_statement_a_kept_one_jumps_back_to() {
        // `inner` is jumped to from outside, so the second loop stays. The
        // first loop defines `first`, which the second loop jumps back to, so
        // it must stay too.
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("inner".to_string())].into(),
                else_body: vec![].into(),
            },
            PreHirStmt::Goto("end".to_string()),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![PreHirStmt::Label("first".to_string())].into(),
            },
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![
                    PreHirStmt::Label("inner".to_string()),
                    PreHirStmt::Goto("first".to_string()),
                ]
                .into(),
            },
            PreHirStmt::Label("end".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = goto::eliminate_redundant_gotos_with(stmts, true);

        let defined = collect_defined_labels(&result);
        let referenced = collect_referenced_label_counts(&result);
        for label in referenced.keys() {
            assert!(
                defined.contains(label),
                "goto target {label:?} lost its label: {result:?}"
            );
        }
    }

    #[test]
    fn post_layout_finalization_removes_fallthrough_created_by_guard_inversion() {
        let body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("skip".to_string()),
                then_body: vec![PreHirStmt::Goto("join".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("inner".to_string()),
                then_body: vec![
                    PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                    PreHirStmt::Goto("join".to_string()),
                ]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("join".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let (inverted, removed) = invert_forward_guard_gotos(body, &HashSet::default());
        assert_eq!(removed, 1);
        assert!(
            collect_referenced_labels(&inverted).contains("join"),
            "guard inversion should first create the nested fallthrough goto"
        );

        let finalized = finalize_structured_body(&HashSet::default(), inverted);
        assert!(
            !collect_referenced_labels(&finalized).contains("join"),
            "post-layout finalization should remove the nested fallthrough goto"
        );
    }

    /// One body per rewrite that moves or copies blocks. Each rewrite does
    /// change its own, so leaving all four alone is not for lack of a match.
    #[test]
    fn a_decided_layout_keeps_every_block_where_it_stands() {
        type Rewrite = fn(Vec<PreHirStmt>) -> usize;
        let none = HashSet::<String>::default;
        let act =
            |name: &str| PreHirStmt::Expr(PreHirExpr::Var(name.to_string()), Default::default());
        let when = |cond: &str, then_body: Vec<PreHirStmt>| PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: then_body.into(),
            else_body: Vec::new().into(),
        };
        let jump = || PreHirStmt::Goto("L".to_string());
        let label = || PreHirStmt::Label("L".to_string());
        let ret = |name: &str| {
            PreHirStmt::Return(Some(PreHirExpr::Var(name.to_string())), Default::default())
        };
        let shared_tail = vec![
            when("a", vec![act("one"), jump()]),
            when("b", vec![act("two"), jump()]),
            ret("x"),
            label(),
            ret("y"),
        ];
        let cases: [(&str, Vec<PreHirStmt>, Rewrite); 4] = [
            ("tail_dup", shared_tail.clone(), |body| {
                duplicate_terminal_tails(body, &HashSet::default()).1
            }),
            ("join_layout", shared_tail, |body| {
                relocate_jump_only_joins(body, &HashSet::default()).1
            }),
            (
                "guard_invert",
                vec![when("a", vec![jump()]), act("span"), label(), ret("y")],
                |body| invert_forward_guard_gotos(body, &HashSet::default()).1,
            ),
            (
                "sink_span",
                vec![
                    when("a", vec![act("inside"), when("b", vec![jump()])]),
                    act("span"),
                    label(),
                    ret("y"),
                ],
                |body| sink_span::sink_spans_into_if_arms(body, &HashSet::default()).1,
            ),
        ];
        for (name, body, rewrite) in cases {
            assert!(rewrite(body.clone()) > 0, "{name} does not match its body");
            let open = finalize_post_layout_body(&none(), body.clone(), BlockLayout::Open);
            assert_ne!(open, body, "{name}");
            let decided = finalize_post_layout_body(&none(), body.clone(), BlockLayout::Decided);
            assert_eq!(decided, body, "{name}");
        }
    }

    /// What does not move a block still happens.
    #[test]
    fn a_decided_layout_still_loses_jumps_and_labels_that_do_nothing() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let out = finalize_post_layout_body(&HashSet::default(), body, BlockLayout::Decided);
        assert_eq!(out, [PreHirStmt::Return(None, Default::default())]);
    }

    #[test]
    fn goto_elim_keeps_loop_tail_goto_to_enclosing_label() {
        let stmts = vec![
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                body: vec![PreHirStmt::Goto("exit".to_string())].into(),
            },
            PreHirStmt::Label("exit".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = eliminate_redundant_gotos(stmts);
        let PreHirStmt::While { body, .. } = &result[0] else {
            panic!("expected while: {result:?}");
        };
        assert_eq!(**body, vec![PreHirStmt::Goto("exit".to_string())]);
    }

    #[test]
    fn goto_elim_keeps_switch_case_tail_goto_to_enclosing_label() {
        let stmts = vec![
            PreHirStmt::Switch {
                origin: Default::default(),
                expr: PreHirExpr::Var("selector".to_string()),
                cases: vec![PreHirSwitchCase {
                    values: vec![1],
                    body: vec![PreHirStmt::Goto("join".to_string())].into(),
                }],
                default: Vec::new().into(),
            },
            PreHirStmt::Label("join".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];

        let result = eliminate_redundant_gotos(stmts);
        let PreHirStmt::Switch { cases, .. } = &result[0] else {
            panic!("expected switch: {result:?}");
        };
        assert_eq!(*cases[0].body, vec![PreHirStmt::Goto("join".to_string())]);
    }

    #[test]
    fn goto_elim_removes_single_ref_label_and_goto_pair() {
        // Goto(L) immediately before Label(L) with a single reference → both removed.
        let stmts = vec![
            PreHirStmt::Goto("lbl".to_string()),
            PreHirStmt::Label("lbl".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let result = eliminate_redundant_gotos(stmts);
        // After empty-jump removal, Label(lbl) + Return remains.
        // Then single-ref inline removes both Goto and Label (they are adjacent).
        // The result should have no Goto and no Label.
        assert!(
            !result.iter().any(|s| matches!(s, PreHirStmt::Goto(_))),
            "goto should be eliminated: {result:?}"
        );
    }

    #[test]
    fn goto_elim_drops_noop_conditional_goto_followed_by_label() {
        // `if (cond) { Goto(L) }; Label(L); Return` → both arms execute `Return`,
        // so the no-op branch and label disappear and `Return` stays unconditional.
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("tail".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("tail".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let result = eliminate_redundant_gotos(stmts);
        assert_eq!(result, vec![PreHirStmt::Return(None, Default::default())]);
    }

    #[test]
    fn goto_elim_noop_conditional_goto_keeps_unconditional_tail_side_effects_and_shared_labels() {
        // 1. Multiple statements after Label(L) remain unconditional.
        let body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("L".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
        ];
        assert_eq!(
            eliminate_redundant_gotos(body),
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: true
                        }
                    ),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
            ]
        );

        // 2. Call in `cond` is preserved as an Expr statement when dropping the branch.
        let call_expr = PreHirExpr::Call {
            origin: None,
            target: "foo".to_string(),
            args: Vec::new(),
            ty: NirType::Bool,
        };
        let with_call = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: call_expr.clone(),
                then_body: vec![PreHirStmt::Goto("L".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        assert_eq!(
            eliminate_redundant_gotos(with_call),
            vec![
                PreHirStmt::Expr(call_expr, Default::default()),
                PreHirStmt::Return(None, Default::default())
            ]
        );

        // 3. Another `Goto(L)` keeps `Label(L)`.
        let shared = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("L".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("again".to_string()),
                then_body: vec![PreHirStmt::Goto("L".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(None, Default::default()),
        ];
        let result = eliminate_redundant_gotos(shared);
        assert!(
            result
                .iter()
                .any(|stmt| matches!(stmt, PreHirStmt::Label(l) if l == "L")),
            "label L still referenced later must be preserved: {result:?}"
        );
    }

    #[test]
    fn normalize_guarded_tail_layout_collapses_adjacent_labels_before_alias_rewrite() {
        let body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("block_alias_a".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("block_alias_a".to_string()),
            PreHirStmt::Label("block_alias_b".to_string()),
            PreHirStmt::Goto("block_tail".to_string()),
            PreHirStmt::Label("block_tail".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ];

        let (normalized, _) = normalize_guarded_tail_layout(body, &HashSet::default());
        assert_eq!(
            normalized,
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_string()),
                    then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Label("block_tail".to_string()),
                PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
            ]
        );
    }

    #[test]
    fn canonicalize_top_level_forward_aliases_rewrites_and_prunes_alias_segment() {
        let body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("block_alias".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Label("block_alias".to_string()),
            PreHirStmt::Goto("block_tail".to_string()),
            PreHirStmt::Label("block_tail".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ];

        let (normalized, rewritten) = canonicalize_top_level_forward_label_aliases(body);
        assert_eq!(rewritten, 1);
        assert_eq!(
            normalized,
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_string()),
                    then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Label("block_tail".to_string()),
                PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
            ]
        );
    }

    #[test]
    fn canonicalize_top_level_forward_aliases_preserves_nontrivial_alias_payload() {
        let body = vec![
            PreHirStmt::Label("block_alias".to_string()),
            PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
            PreHirStmt::Goto("block_tail".to_string()),
            PreHirStmt::Label("block_tail".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ];

        let (normalized, rewritten) = canonicalize_top_level_forward_label_aliases(body.clone());
        assert_eq!(rewritten, 0);
        assert_eq!(normalized, body);
    }

    #[test]
    fn orphan_goto_labels_detects_missing_declarations() {
        let body = vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: vec![PreHirStmt::Goto("block_140001890".to_string())].into(),
        }];
        assert_eq!(
            orphan_goto_labels(&body),
            vec!["block_140001890".to_string()]
        );
        assert!(has_orphan_goto_labels(&body));
    }

    #[test]
    fn orphan_goto_labels_empty_when_all_targets_declared() {
        let body = vec![
            PreHirStmt::Label("block_140001890".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        assert!(orphan_goto_labels(&body).is_empty());
        assert!(!has_orphan_goto_labels(&body));
    }

    #[test]
    fn finalize_structured_body_inlines_single_predecessor_dead_forward_segment() {
        let body = vec![
            PreHirStmt::Goto("block_join".to_string()),
            PreHirStmt::Expr(
                PreHirExpr::Var("dead_unreachable".to_string()),
                Default::default(),
            ),
            PreHirStmt::Goto("block_join".to_string()),
            PreHirStmt::Label("block_join".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ];

        let finalized = finalize_structured_body(&HashSet::default(), body);
        assert_eq!(
            finalized,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("ret".to_string())),
                Default::default()
            )]
        );
    }

    /// A block reachable only via a synthetic edge (e.g. a C++ exception
    /// landing pad -- see `StructuringHost::lsda_landing_pad_labels`) has
    /// no `Goto` anywhere in the text pointing at its label. Without
    /// protection, `finalize_structured_body` would treat it exactly like
    /// the genuinely-dead segment in the test above and delete it -- this
    /// pins that a `protected` label survives instead.
    #[test]
    fn finalize_structured_body_protects_unreferenced_landing_pad_label() {
        let body = vec![
            PreHirStmt::Goto("block_join".to_string()),
            PreHirStmt::Label("block_landing_pad".to_string()),
            PreHirStmt::Expr(
                PreHirExpr::Var("catch_handler_call".to_string()),
                Default::default(),
            ),
            PreHirStmt::Goto("block_join".to_string()),
            PreHirStmt::Label("block_join".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ];
        let protected: HashSet<String> = ["block_landing_pad".to_string()].into_iter().collect();

        let finalized = finalize_structured_body(&protected, body);
        // The landing pad's label survives (the actual point of this test).
        // The trailing `Goto("block_join")` -> `Label("block_join")` pair
        // collapses via ordinary "empty jump removal" -- unrelated to
        // protection, just `eliminate_redundant_gotos` doing its normal job.
        assert_eq!(
            finalized,
            vec![
                PreHirStmt::Goto("block_join".to_string()),
                PreHirStmt::Label("block_landing_pad".to_string()),
                PreHirStmt::Expr(
                    PreHirExpr::Var("catch_handler_call".to_string()),
                    Default::default()
                ),
                PreHirStmt::Label("block_join".to_string()),
                PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
            ]
        );
    }

    #[test]
    fn finalize_post_layout_body_protects_landing_pad_after_return() {
        let body = vec![
            PreHirStmt::Expr(PreHirExpr::Var("try_call".to_string()), Default::default()),
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
            PreHirStmt::Label("block_landing_pad".to_string()),
            PreHirStmt::Expr(
                PreHirExpr::Var("catch_handler_call".to_string()),
                Default::default(),
            ),
            PreHirStmt::Return(
                Some(PreHirExpr::Var("catch_ret".to_string())),
                Default::default(),
            ),
        ];
        let protected: HashSet<String> = ["block_landing_pad".to_string()].into_iter().collect();

        let finalized = finalize_post_layout_body(&protected, body.clone(), BlockLayout::Open);
        assert_eq!(finalized, body);

        let unprotected = finalize_post_layout_body(&HashSet::default(), body, BlockLayout::Open);
        assert_eq!(unprotected.len(), 2);
    }

    #[test]
    fn cleanup_redundant_labels_protecting_keeps_unreferenced_protected_label() {
        // The label must NOT be the first statement (`cleaned.is_empty()`
        // already keeps a leading label unconditionally) -- placing an
        // unrelated statement first exercises the actual `referenced`/
        // `protected` check this test is pinning.
        let body = vec![
            PreHirStmt::Expr(PreHirExpr::Var("leading".to_string()), Default::default()),
            PreHirStmt::Label("block_unreferenced".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let protected: HashSet<String> = ["block_unreferenced".to_string()].into_iter().collect();

        // Baseline: with no protection, an unreferenced mid-body label is
        // dropped by ordinary cleanup (matching `cleanup_redundant_labels`'s
        // behavior with `global_refs: None`).
        let unprotected = cleanup_redundant_labels_protecting(body.clone(), &HashSet::default());
        assert_eq!(
            unprotected,
            vec![
                PreHirStmt::Expr(PreHirExpr::Var("leading".to_string()), Default::default()),
                PreHirStmt::Return(None, Default::default()),
            ]
        );

        let protected_result = cleanup_redundant_labels_protecting(body, &protected);
        assert_eq!(
            protected_result,
            vec![
                PreHirStmt::Expr(PreHirExpr::Var("leading".to_string()), Default::default()),
                PreHirStmt::Label("block_unreferenced".to_string()),
                PreHirStmt::Return(None, Default::default()),
            ]
        );
    }

    #[test]
    fn strip_duplicate_label_definitions_keeps_first_only() {
        let body = vec![
            PreHirStmt::Label("L".to_string()),
            PreHirStmt::Expr(PreHirExpr::Var("a".to_string()), Default::default()),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![PreHirStmt::Label("L".to_string()), PreHirStmt::Continue].into(),
            },
        ];
        let cleaned = strip_duplicate_label_definitions(body);
        let mut labels = 0usize;
        fn count(stmts: &[PreHirStmt], n: &mut usize) {
            for s in stmts {
                match s {
                    PreHirStmt::Label(_) => *n += 1,
                    PreHirStmt::While { body, .. } => count(body, n),
                    _ => {}
                }
            }
        }
        count(&cleaned, &mut labels);
        assert_eq!(labels, 1, "{cleaned:?}");
    }

    #[test]
    fn strip_post_total_infloop_removes_rehosted_label_residual() {
        // while(1) { L: …; if (c) break; else continue; }
        // do { work } while;   // unlabeled multi-emit body
        // goto L;
        let body = vec![
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![
                    PreHirStmt::Label("block_inner".to_string()),
                    PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: PreHirExpr::Var("done".to_string()),
                        then_body: vec![PreHirStmt::Break].into(),
                        else_body: vec![PreHirStmt::Continue].into(),
                    },
                ]
                .into(),
            },
            PreHirStmt::DoWhile {
                origin: Default::default(),
                body: vec![PreHirStmt::Expr(
                    PreHirExpr::Var("work".to_string()),
                    Default::default(),
                )]
                .into(),
                cond: PreHirExpr::Var("more".to_string()),
            },
            PreHirStmt::Goto("block_inner".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let cleaned = strip_post_total_infloop_label_residuals(body);
        assert_eq!(cleaned.len(), 2, "{cleaned:?}");
        assert!(matches!(cleaned[0], PreHirStmt::While { .. }));
        assert!(matches!(cleaned[1], PreHirStmt::Return(None, _)));
    }

    #[test]
    fn dedupe_structured_region_entry_labels_removes_outer_loop_header_duplicate() {
        let body = vec![
            PreHirStmt::Label("block_140001890".to_string()),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![
                    PreHirStmt::Label("block_140001890".to_string()),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("x".to_string()),
                        rhs: PreHirExpr::Const(
                            0,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    },
                ]
                .into(),
            },
        ];

        let deduped = dedupe_structured_region_entry_labels(body);
        assert_eq!(deduped.len(), 1);
        let PreHirStmt::While { body, .. } = &deduped[0] else {
            panic!("expected while");
        };
        assert_eq!(body.len(), 2);
        assert!(matches!(body[0], PreHirStmt::Label(ref l) if l == "block_140001890"));
    }

    #[test]
    fn duplicate_structured_label_keeps_unique_residual_statements() {
        let body = vec![
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![PreHirStmt::Label("block_residual".to_string())].into(),
            },
            PreHirStmt::Label("block_residual".to_string()),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("output".to_string()),
                rhs: PreHirExpr::Const(
                    7,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            },
        ];

        let deduped = strip_duplicate_label_definitions(body);
        assert_eq!(
            deduped
                .iter()
                .filter(
                    |stmt| matches!(stmt, PreHirStmt::Label(label) if label == "block_residual")
                )
                .count(),
            0,
            "the nested definition owns the C label"
        );
        assert!(
            deduped.iter().any(
                |stmt| matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if name == "output")
            ),
            "deduplicating a label must not delete the residual block's statements"
        );
    }

    #[test]
    fn guard_clause_promotion_converts_forward_goto_to_early_return() {
        // Pattern: if (n <= 0) { goto end }; loop_body; return sum; end: return 0
        // Expected: if (n <= 0) { return 0 }; loop_body; return sum
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Goto("block_end".to_string())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("sum".to_string()),
                rhs: PreHirExpr::Var("work".to_string()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("sum".to_string())), Default::default()),
            PreHirStmt::Label("block_end".to_string()),
            PreHirStmt::Return(
                Some(PreHirExpr::Var("zero".to_string())),
                Default::default(),
            ),
        ];
        let result = eliminate_redundant_gotos(stmts);
        assert_eq!(
            result,
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_string()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("zero".to_string())),
                        Default::default()
                    )]
                    .into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("sum".to_string()),
                    rhs: PreHirExpr::Var("work".to_string()),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("sum".to_string())), Default::default()),
            ]
        );
    }
}
