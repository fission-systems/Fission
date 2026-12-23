//! Midend **normalize** owner (ADR 0012).
//!
//! HIR normalization passes: arith, idioms, memory, global opts, recovery, typing.
//! Shared substrate comes from [`fission_midend_core`].

#![cfg_attr(not(test), forbid(unsafe_code))]
#![allow(clippy::all)]
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_assignments)]

/// Fixed-seed hasher, crate-wide. Many normalize passes (copy propagation,
/// variable merge/coalescing, constant propagation) build a `HashMap`/
/// `HashSet` of candidate variable names during a single deterministic walk
/// over the HIR body, then consume it via point lookups -- safe regardless
/// of iteration order. But a few build one and then *iterate* it to pick a
/// representative among several equally-valid candidates (e.g. which of
/// two copy-related temps survives), and std's per-process-random
/// `RandomState` made that choice -- and therefore decompiled output --
/// depend on which order the hasher happened to lay out that run. See
/// PROJECT.md's determinism notes (this crate was not covered by the
/// original fission-pcode::midend + fission-midend-structuring sweep).
pub(crate) type HashMap<K, V> = std::collections::HashMap<K, V, rustc_hash::FxBuildHasher>;
pub(crate) type HashSet<K> = std::collections::HashSet<K, rustc_hash::FxBuildHasher>;

/// Shared prelude for historical `use super::super::*` midend imports.
pub mod prelude {
    pub(crate) use crate::{HashMap, HashSet};
    pub use fission_midend_prehir::action_pipeline::{
        self, ActionGroup, ActionPool, Gate, GhidraActionConcept, Pass, PassBudget, PassCtx,
        PassOutcome, Pipeline, Repeat, STRUCTURING_TIME_CEILING_SECS, count_hir_blocks,
        count_hir_stmts, fn_pass, group, hir_shape, is_large_hir_function, run_pass_logged,
    };
    // Nir* shared metadata (no embedded AST) from the base substrate crate --
    // glob import rather than a curated list (this crate never constructs
    // `HirStmt`/etc directly, so the unused Hir* names being in scope too is
    // harmless dead space, and a curated list is a whack-a-mole of missed
    // items every time this crate starts using one more Nir*/procedure-
    // summary type).
    pub use fission_midend_core::ir::*;
    // PreHirStmt/PreHirExpr/etc, plus the Nir* re-exports fission-midend-prehir itself
    // needs -- this crate operates purely on PreHIR, never HIR.
    pub use fission_midend_core::wave_stats;
    pub use fission_midend_core::{
        AbiRegisterNames, AbiState, CallingConvention, SWITCH_FALLTHROUGH_SENTINEL,
    };
    pub use fission_midend_prehir::ir::*;
    pub use fission_midend_prehir::util::{
        cleanup_redundant_labels, collect_referenced_labels, expr_has_side_effecting_call,
        expr_type, fold_logical_chain, format_expr_key, is_pure_intrinsic_call, negate_expr,
        next_temp_name, pre_hir_body_expr_nodes_fit_budget, pre_hir_function_expr_nodes_fit_budget,
        rename_vars_in_stmts, simplify_logical_expr, strip_casts,
    };
    pub use fission_midend_prehir::vsa::{apply_jump_resolver_pass, jump_resolver_candidate_count};
    pub use std::collections::{BTreeMap, BTreeSet};
}

mod analysis;
pub mod arith;
mod cleanup;
pub mod global_opt;
pub mod idioms;
pub mod memory;
pub mod pipeline;
pub mod recovery;
mod rule_normalizer;
mod subvar_flow;
mod types;
pub use types::{set_operand_metatype_names, snapshot_operand_metatype_names};

pub use rule_normalizer::apply_rule_normalization;

pub use pipeline::{GlobalSymbolContext, NormalizeContext, NormalizeContextGuard};

pub use types::apply_callsite_type_prop_pass;
pub use types::{BindingTypeEvidence, binding_type_evidence};
pub use types::{api_param_string_literal_width, is_known_api_signature};

pub use analysis::defuse::constant_folding_pass;
pub use arith::fold_unordered_predicates;
pub use cleanup::canonicalize_extension_binding_casts_over_variables;
/// Pure `x = x` / adjacent-duplicate assign cleanup (nested Block/If safe).
pub use cleanup::eliminate_redundant_var_assigns;
pub use cleanup::propagate_copies_in_runs;
pub use cleanup::prune_unobservable_scratch;
/// `c ? a : b` inside an arm that already decided `c` (see the pass docs).
pub use global_opt::fold_branch_decided_selects;
pub use recovery::{VariableSplitStats, split_register_named_variable_webs};

#[allow(dead_code)]
pub fn normalize_function_body(body: &mut Vec<prelude::PreHirStmt>) {
    pipeline::normalize_function_body(body);
}

/// Run the full normalize pipeline on a structured function.
pub fn normalize_hir_function(func: &mut prelude::PreHirFunction) {
    normalize_hir_function_with_context(func, &NormalizeContext::default());
}

/// Run the full normalize pipeline with the per-function facts it needs.
///
/// The context is owned by this crate and installed only for the duration of
/// the normalize pipeline. Callers therefore pass function inputs explicitly
/// without reaching into the leaf passes' compatibility storage, and a
/// failed/panicking function cannot leave its symbols or landing-pad labels
/// active for the next function on the same worker thread.
pub fn normalize_hir_function_with_context(
    func: &mut prelude::PreHirFunction,
    context: &NormalizeContext,
) {
    normalize_hir_function_with_context_and_facts(func, context, None);
}

/// Run the normalize pipeline with an optional caller-owned fact sink.
///
/// The sink is borrowed only for this invocation and is reborrowed by the
/// action-pipeline context. This keeps `DecompFacts` an orchestration boundary
/// rather than making normalize depend on a concrete decompiler context.
pub fn normalize_hir_function_with_context_and_facts(
    func: &mut prelude::PreHirFunction,
    context: &NormalizeContext,
    decomp_facts: Option<&mut dyn prelude::DecompFacts>,
) {
    let _guard = NormalizeContextGuard::install(context);
    pipeline::normalize_hir_function_with_facts(func, decomp_facts);
}

/// Take and reset normalize-wave telemetry counters for the current thread.
pub fn take_normalize_wave_stats() -> fission_midend_core::NirBuildStats {
    fission_midend_core::wave_stats::take_normalize_wave_stats()
}

#[allow(dead_code)]
pub fn normalize_stmt(stmt: &mut prelude::PreHirStmt) {
    pipeline::normalize_stmt(stmt);
}

// Re-export shared types and canonical alias query surface for facade callers.
pub use fission_midend_core::NirBuildStats;
pub use fission_midend_prehir::{PreHirFunction, PreHirStmt};
pub use global_opt::apply_redundant_load_elimination;
pub use memory::{
    AliasAnalysisContext, AliasAssumptions, AliasQueryStats, AliasResult, AliasRevisionMismatch,
    ByteInterval, EscapeStatus, MemoryAccessDescriptor, MemoryAddressSpace, MemoryObjectId,
    OffsetPrecision, ProvenanceEvidence,
};
