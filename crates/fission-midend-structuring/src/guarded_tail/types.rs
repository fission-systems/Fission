//! Guarded-tail shared types.

use crate::HashMap;
use crate::regions::{RegionKind, RegionLegality, RegionRejectionReason};
use fission_midend_prehir::{PreHirExpr, PreHirStmt};

pub fn guarded_tail_call_target_is_known_pure_helper(target: &str) -> bool {
    matches!(target, "__carry" | "__scarry" | "__sborrow" | "__popcount")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedTailCanonicalizationFailure {
    MultiplePayloadEntries,
    InterleavedJoinUses,
    NonterminalJoinLabel,
    NestedTailEscape,
    AliasNotFallthrough,
    AliasHasMultipleInternalPredecessors,
    AliasHasNonlocalRef,
    PayloadCrossesJoin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedBeforeOwnershipClass {
    GuardFamilyInternalizable,
    PairedBoundaryInternalizable,
    NestedBeforeExternalOwner,
    NestedBeforeCrossesTerminalJoin,
    NestedBeforeNonlocalPayload,
    NestedBeforeUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasOwnershipLegalityReason {
    Complete,
    ExternalOwner,
    CrossesTerminalJoin,
    NonlocalPayload,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedBeforeAliasWitness {
    pub stmt_idx: usize,
    pub cond: Option<PreHirExpr>,
    pub class: NestedBeforeOwnershipClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasOwnershipProof {
    pub label: String,
    pub raw_nested_before: usize,
    pub internalized_nested_before: usize,
    pub class: NestedBeforeOwnershipClass,
    pub legality_reason: AliasOwnershipLegalityReason,
    pub witnesses: Vec<NestedBeforeAliasWitness>,
}

impl AliasOwnershipProof {
    pub fn effective_nested_before(&self) -> usize {
        self.raw_nested_before
            .saturating_sub(self.internalized_nested_before)
    }

    pub fn is_complete(&self) -> bool {
        matches!(self.legality_reason, AliasOwnershipLegalityReason::Complete)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedTailWitnessRejection {
    MissingTerminalJoin,
    SideEntryConflict,
    AliasInterleaveConflict,
    AmbiguousFollow,
    NonCanonicalLayout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionShapeWitness {
    pub target_label: String,
    pub label_idx: usize,
    pub keep_middle_when_cond_true: bool,
    pub middle: Vec<PreHirStmt>,
    pub external_redirects: Vec<(String, String)>,
    pub terminal_join_present: bool,
    pub follow_witness: bool,
    pub side_entry_free: bool,
    pub alias_interleave_legal: bool,
}

impl RegionShapeWitness {
    pub fn is_complete(&self) -> bool {
        self.terminal_join_present
            && self.follow_witness
            && self.side_entry_free
            && self.alias_interleave_legal
    }

    pub fn region_legality(&self) -> RegionLegality {
        RegionLegality {
            entry_unique: true,
            terminal_join_present: self.terminal_join_present,
            follow_witness: self.follow_witness,
            postdom_witness: self.terminal_join_present && self.follow_witness,
            side_entry_free: self.side_entry_free,
            side_exit_legal: self.follow_witness,
            alias_interleave_legal: self.alias_interleave_legal,
            selector_side_effect_free: false,
            ordinal_domain_complete: false,
            shared_tail_conflict_free: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedTailReadKind {
    AssignRhs,
    ConditionExpr,
    ReturnExpr,
    CallArg,
    SwitchSelector,
    NestedExpr,
    JoinPhiLikeUse,
    MiddleGoto,
    ExternalForwardGoto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailReplacementRead {
    pub stmt_idx: usize,
    pub kind: GuardedTailReadKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailExportedBinding {
    pub def_stmt_idx: usize,
    pub binding_name: String,
    pub replacement_source: PreHirExpr,
    pub read_sites: Vec<GuardedTailReplacementRead>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailSyntheticMerge {
    pub binding_name: String,
    pub replacement_target: String,
    pub then_value: PreHirExpr,
    pub else_value: PreHirExpr,
    pub read_sites: Vec<GuardedTailReplacementRead>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailTrial {
    pub witness: RegionShapeWitness,
    pub follow_block: Option<String>,
    pub candidate_reads: Vec<GuardedTailReplacementRead>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedTailExecutionRejection {
    Witness(GuardedTailWitnessRejection),
    ReplacementIncomplete,
    MustEmitLabelConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailVerification {
    pub region_legality: RegionLegality,
    pub replacement_complete: bool,
    pub removable_ops_legal: bool,
    pub rewritten_middle: Vec<PreHirStmt>,
    pub exported_bindings: Vec<GuardedTailExportedBinding>,
    pub rejection_reason: Option<GuardedTailExecutionRejection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailExecutionPlan {
    pub synthetic_merges: Vec<GuardedTailSyntheticMerge>,
    pub redirects: Vec<(String, String)>,
    pub rewritten_middle: Vec<PreHirStmt>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardedTailReplacementCache {
    pub else_sources: HashMap<String, PreHirExpr>,
}

impl From<GuardedTailWitnessRejection> for RegionRejectionReason {
    fn from(value: GuardedTailWitnessRejection) -> Self {
        match value {
            GuardedTailWitnessRejection::MissingTerminalJoin => Self::MissingTerminalJoin,
            GuardedTailWitnessRejection::SideEntryConflict => Self::SideEntryConflict,
            GuardedTailWitnessRejection::AliasInterleaveConflict => Self::AliasInterleaveConflict,
            GuardedTailWitnessRejection::AmbiguousFollow => Self::AmbiguousFollow,
            GuardedTailWitnessRejection::NonCanonicalLayout => Self::NonCanonicalLayout,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionGateRejection {
    MustEmitLabel,
    MustEmitLabelSurvivingMiddleRef,
    MustEmitLabelSurvivingExternalRef,
    MustEmitLabelOwnerConflict,
    NotSinglePredSucc,
    ExternalEntry,
    LoopOrSwitchTarget,
}

#[derive(Clone, Copy)]
pub enum PromotionShapeRejection {
    MissingTerminalJoinTarget,
    EmptyNonterminalTail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionAssumption {
    pub expr: PreHirExpr,
    pub value: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuffixTailRejection {
    SuffixHasSideEffect { stmt_idx: usize },
    SuffixHasNonTerminalGoto { stmt_idx: usize, target: String },
    SuffixHasNestedOrNonlocalRef { stmt_idx: usize },
    SuffixHasLabelCrossing { stmt_idx: usize, label: String },
    SuffixHasExternalEntry { stmt_idx: usize, label: String },
    SuffixHasLoopOrSwitchCrossing { stmt_idx: usize },
    SuffixAliasRedirectUnresolved { stmt_idx: usize, label: String },
}

impl SuffixTailRejection {
    pub fn stmt_idx(&self) -> usize {
        match self {
            Self::SuffixHasSideEffect { stmt_idx }
            | Self::SuffixHasNestedOrNonlocalRef { stmt_idx }
            | Self::SuffixHasLoopOrSwitchCrossing { stmt_idx } => *stmt_idx,
            Self::SuffixHasNonTerminalGoto { stmt_idx, .. }
            | Self::SuffixHasLabelCrossing { stmt_idx, .. }
            | Self::SuffixHasExternalEntry { stmt_idx, .. }
            | Self::SuffixAliasRedirectUnresolved { stmt_idx, .. } => *stmt_idx,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuffixExternalEntryBudget {
    pub raw_refs: usize,
    pub internal_top_level_refs: usize,
    pub suffix_safe_refs: usize,
    pub guard_family_internalized_refs: usize,
    pub paired_nested_boundary_refs: usize,
    pub effective_external_refs: usize,
    pub allowed_external_refs: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalEntryRefKind {
    TopLevelExternalGoto,
    NestedConditionalGoto,
    AliasRedirectDerived,
    LoopSwitchDerived,
    UnknownExternalEntry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedSuffixShapeKind {
    NestedSingleGotoThen,
    NestedSingleGotoElse,
    NestedBothBranches,
    NestedMultiStmtBranch,
    NestedNonlocalTarget,
    NestedGuardFamilyMismatch,
    NestedCrossesTerminalJoin,
    NestedUnknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuffixSideEffectShapeKind {
    PureRegisterAssign,
    PureTempAssign,
    MemoryReadOnlyAssign,
    CallExprSideEffect,
    MemoryWrite,
    VolatileOrUnknownLoad,
    CompoundAssignOrPhiLike,
    UnknownSideEffect,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuffixCallEffectShapeKind {
    VoidUnknownCall,
    ReturnValueIgnoredCall,
    ReturnValueAssignedLocal,
    PureKnownHelperCall,
    MemoryMutatingCall,
    ControlEffectCall,
    UnknownCallEffect,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedEntryBoundaryContext {
    pub label_idx: Option<usize>,
    pub label_in_current_suffix_window: bool,
    pub raw_refs: usize,
    pub internal_candidate_refs: usize,
    pub suffix_safe_refs: usize,
    pub external_pre_guard_internalization: usize,
    pub external_entry_kind: Option<ExternalEntryRefKind>,
    pub external_entry_ref_stmt_idx: Option<usize>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedBoundaryRefTrace {
    pub stmt_idx: usize,
    pub kind: ExternalEntryRefKind,
    pub cond: Option<PreHirExpr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedBoundaryPairTrace {
    pub ref_count: usize,
    pub same_guard_family: bool,
    pub relation_reason: Option<&'static str>,
    pub conds: Vec<PreHirExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTailRewriteResult {
    pub stmts: Vec<PreHirStmt>,
    pub unresolved_join_refs: usize,
    /// Every path through the sequence jumped to the join, so nothing after
    /// the sequence runs on any of them.
    pub exits_to_join: bool,
    /// Some paths jumped to the join and others did not. A jump to the join
    /// is rewritten into running off the end of `stmts`, which is the join
    /// only when nothing follows `stmts`: anything that does follow runs on
    /// the paths that jumped as well.
    pub exits_on_some_paths: bool,
}
