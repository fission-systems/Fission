//! Central numeric thresholds for identity and packed-binary evidence.
//!
//! Defaults match pre-refactor literals in `fission-loader` identity scoring/policy.
//! Confidence tiers are applied in the loader; this module holds numeric policy only.

/// Numeric thresholds used to map identity scores to confidence tiers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IdentityEvidenceThresholds {
    /// Scores `<= score_low_max` map to Low confidence.
    pub score_low_max: u32,
    /// Scores `<= score_medium_max` (and `> score_low_max`) map to Medium.
    pub score_medium_max: u32,
    /// Minimum distinct evidence sources required to keep High after score band allows it.
    pub high_min_distinct_sources: usize,
    /// Packer/protector kinds need `score >= this` to remain High (with sources satisfied).
    pub packer_protector_high_min_score: u32,
}

impl IdentityEvidenceThresholds {
    /// Default identity evidence thresholds.
    pub const DEFAULT: Self = Self {
        score_low_max: 3,
        score_medium_max: 5,
        high_min_distinct_sources: 2,
        packer_protector_high_min_score: 7,
    };
}

/// Version string for the packed score policy.
pub const PACKED_SCORE_POLICY_VERSION: &str = "packed-layout-heuristic/v2";

/// Numeric policy values used to score packed-binary evidence.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PackedScorePolicy {
    /// Policy version identifier.
    pub policy_version: &'static str,
    /// Minimum entropy coverage required for absence of a packed signal.
    pub min_entropy_coverage_for_absence: f32,
    /// Entropy weight applied per section.
    pub entropy_weight_per_section: f32,
    /// Maximum number of sections counted toward the entropy score.
    pub entropy_section_cap: usize,
    /// Score bump applied when a packer is present.
    pub packer_present_bump: f32,
    /// Score bump applied when unmapped trailing bytes (an overlay) are present.
    pub overlay_bump: f32,
    /// Deduction applied when the entry point is inside the text section.
    pub deduction_entry_in_text_section: f32,
    /// Deduction applied when the import table is rich.
    pub deduction_rich_import_table: f32,
    /// Deduction applied when debug information is present.
    pub deduction_debug_present: f32,
    /// Deduction applied when no high-entropy executable section is found.
    pub deduction_no_high_entropy_executable: f32,
    /// Deduction applied when compiler confidence is medium or high.
    pub deduction_compiler_medium_or_high: f32,
}

impl PackedScorePolicy {
    /// Default packed score policy values.
    pub const DEFAULT: Self = Self {
        policy_version: PACKED_SCORE_POLICY_VERSION,
        min_entropy_coverage_for_absence: 1.0,
        entropy_weight_per_section: 0.15,
        entropy_section_cap: 3,
        packer_present_bump: 0.35,
        overlay_bump: 0.1,
        deduction_entry_in_text_section: 0.15,
        deduction_rich_import_table: 0.12,
        deduction_debug_present: 0.12,
        deduction_no_high_entropy_executable: 0.08,
        deduction_compiler_medium_or_high: 0.1,
    };
}

/// Numeric thresholds for auxiliary identity evidence.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AuxiliaryEvidenceThresholds {
    /// Import symbol count at or above which the import table is considered rich.
    pub import_table_rich_symbol_count: usize,
    /// Highest score a Low-confidence detection may have and still count as a weak signal.
    pub weak_signal_score_cap: u32,
}

impl AuxiliaryEvidenceThresholds {
    /// Default auxiliary evidence threshold values.
    pub const DEFAULT: Self = Self {
        import_table_rich_symbol_count: 16,
        weak_signal_score_cap: 3,
    };
}

/// Aggregate evidence policy thresholds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EvidencePolicy {
    /// Identity evidence thresholds.
    pub identity: IdentityEvidenceThresholds,
    pub packed: PackedScorePolicy,
    pub auxiliary: AuxiliaryEvidenceThresholds,
}

impl EvidencePolicy {
    pub const DEFAULT: Self = Self {
        identity: IdentityEvidenceThresholds::DEFAULT,
        packed: PackedScorePolicy::DEFAULT,
        auxiliary: AuxiliaryEvidenceThresholds::DEFAULT,
    };
}
