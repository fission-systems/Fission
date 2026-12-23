//! Serializable Fission-side knowledge provenance and resolution states.

use serde::{Deserialize, Serialize};

pub use fission_kb::provenance::{KnowledgeClaimProvenance, KnowledgeProvenance};

/// Source identifiers used in provenance records.
pub const FKB_SOURCE: &str = "fkb";
pub const LEGACY_FUNCTIONDB_SOURCE: &str = "legacy_functiondb";
pub const LEGACY_TYPEDB_SOURCE: &str = "legacy_typedb";

/// Lifecycle of a piece of knowledge considered during analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeStatus {
    /// Returned by a resolver query.
    Candidate,
    /// Passed applicability and trust checks.
    Eligible,
    /// Actually contributed to the analysis result.
    Applied,
    /// Failed validation / trust / eligibility.
    Rejected,
    /// Conflicting candidates prevented a choice.
    Ambiguous,
    /// A higher-priority source or fact superseded this candidate.
    Superseded,
}

/// Category of applied knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeKind {
    FunctionName,
    Prototype,
    StructFields,
}

/// One concrete NIR/HIR location where source knowledge was applied.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KnowledgeApplicationSite {
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_offset: Option<u32>,
}

/// One traceable knowledge event for a decompiled function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeRecord {
    pub kind: KnowledgeKind,
    pub status: KnowledgeStatus,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<KnowledgeProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_provenance: Option<KnowledgeProvenance>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applications: Vec<KnowledgeApplicationSite>,
}

impl KnowledgeRecord {
    #[must_use]
    pub fn new(kind: KnowledgeKind, status: KnowledgeStatus, source: impl Into<String>) -> Self {
        Self {
            kind,
            status,
            source: source.into(),
            name: None,
            target_address: None,
            location: None,
            reason: None,
            provenance: None,
            structural_provenance: None,
            applications: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    #[must_use]
    pub fn with_target_address(mut self, address: u64) -> Self {
        self.target_address = Some(address);
        self
    }

    #[must_use]
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    #[must_use]
    pub fn with_provenance(mut self, provenance: KnowledgeProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    #[must_use]
    pub fn with_structural_provenance(mut self, provenance: KnowledgeProvenance) -> Self {
        self.structural_provenance = Some(provenance);
        self
    }

    #[must_use]
    pub fn with_applications(mut self, mut applications: Vec<KnowledgeApplicationSite>) -> Self {
        applications.sort();
        applications.dedup();
        self.applications = applications;
        self
    }
}

/// Environment switch for emitting knowledge provenance JSON. Enabled by
/// default; `0`/`false`/`off`/`no` disables collection/reporting without
/// changing analysis decisions.
pub const KNOWLEDGE_PROVENANCE_ENV: &str = "FISSION_KNOWLEDGE_PROVENANCE";

/// Opt-in switch for emitting legacy FunctionDB/TypeDB provenance records.
/// Default off preserves the Phase 1-C rule that legacy-only runs keep the
/// pre-provenance JSON shape.
pub const LEGACY_KNOWLEDGE_PROVENANCE_ENV: &str = "FISSION_KNOWLEDGE_PROVENANCE_LEGACY";

#[must_use]
pub fn knowledge_provenance_enabled() -> bool {
    match std::env::var(KNOWLEDGE_PROVENANCE_ENV) {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

#[must_use]
pub fn legacy_knowledge_provenance_enabled() -> bool {
    if !knowledge_provenance_enabled() {
        return false;
    }
    match std::env::var(LEGACY_KNOWLEDGE_PROVENANCE_ENV) {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "off" | "no"
        ),
        Err(_) => false,
    }
}
