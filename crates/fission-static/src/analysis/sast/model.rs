//! Typed report contract for the source-capable SAST engine (`fission.sast.v1`).
//!
//! Results are leads for review, never vulnerability verdicts. Addresses are
//! hex strings so 64-bit values survive JSON consumers that read numbers as
//! doubles; every list is sorted deterministically.

use std::collections::BTreeMap;

use serde::Serialize;

use super::catalog::CheckSpec;
use super::ir::Language;

pub const SAST_SCHEMA: &str = "fission.sast.v1";

/// Which input the report analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SastMode {
    Source,
    Binary,
    BinaryWithSource,
}

/// Strength of evidence behind a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultTier {
    /// A static check rule fired.
    Lead,
    /// The deciding fact was unknown; the reason is kept.
    Unknown,
    /// An emulator run saw input-derived bytes in the argument (Phase 4).
    Observed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingOrigin {
    Source,
    Binary,
}

/// Where in the input a result points. Source results carry a file region;
/// binary results carry a call-site address, and a file region when source
/// context was supplied.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ResultLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_address: Option<String>,
}

impl ResultLocation {
    pub fn from_span(span: &super::ir::Span) -> Self {
        Self {
            file: Some(span.file.clone()),
            line: Some(span.start_line),
            column: Some(span.start_column),
            end_line: Some(span.end_line),
            end_column: Some(span.end_column),
            address: None,
            function_address: None,
        }
    }

    pub fn from_binary(address: u64, function_address: Option<u64>) -> Self {
        Self {
            file: None,
            line: None,
            column: None,
            end_line: None,
            end_column: None,
            address: Some(format!("0x{address:x}")),
            function_address: function_address.map(|address| format!("0x{address:x}")),
        }
    }

    pub fn with_source_span(mut self, span: &super::ir::Span) -> Self {
        self.file = Some(span.file.clone());
        self.line = Some(span.start_line);
        self.column = Some(span.start_column);
        self.end_line = Some(span.end_line);
        self.end_column = Some(span.end_column);
        self
    }
}

/// A normalized origin of one argument value. Binary and source results use
/// the same shape so checks and SARIF rendering read one contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginFact {
    Source {
        name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        function: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        line: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        column: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        call_site: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        taint: Option<String>,
    },
    StringLiteral {
        text: String,
    },
    Constant {
        value: String,
    },
    LocalBuffer {
        name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        frame_offset: Option<i64>,
    },
    Parameter {
        #[serde(skip_serializing_if = "Option::is_none")]
        function: Option<String>,
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    CallReturn {
        #[serde(skip_serializing_if = "Option::is_none")]
        callee: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        call_site: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        line: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        column: Option<u32>,
    },
    Global {
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Memory {
        base: Box<OriginFact>,
    },
    Unknown {
        reason: String,
    },
    NonLiteral {
        reason: String,
    },
    Adjusted {
        base: Box<OriginFact>,
    },
}

impl OriginFact {
    pub fn source_name(&self) -> Option<&str> {
        match self {
            Self::Source { name, .. } => Some(name),
            Self::Adjusted { base } => base.source_name(),
            _ => None,
        }
    }

    pub fn unknown_reason(&self) -> Option<&str> {
        match self {
            Self::Unknown { reason } => Some(reason),
            Self::Adjusted { base } => base.unknown_reason(),
            _ => None,
        }
    }

    pub fn string_literal(&self) -> Option<&str> {
        match self {
            Self::StringLiteral { text } => Some(text),
            Self::Adjusted { base } => base.string_literal(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgumentReport {
    pub slot: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversion: Option<String>,
    pub origins: Vec<OriginFact>,
    pub tainted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_literal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room: Option<u64>,
}

/// One finding, sorted by location then check id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    pub check: String,
    pub cwe: String,
    pub tier: ResultTier,
    /// Rule clause that fired, e.g. `command_slot_reaches_source`.
    pub basis: String,
    pub origin: FindingOrigin,
    pub language: Language,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub location: ResultLocation,
    pub sink: String,
    pub slots: Vec<usize>,
    /// The slots the rule inspected, with their origins.
    pub arguments: Vec<ArgumentReport>,
    /// Source line of a binary call site when source context was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_location: Option<ResultLocation>,
    /// Call path from source to sink, when one was reconstructed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flow: Vec<ResultLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Evidence-ledger claim id when an emulator run observed the argument
    /// (tier `observed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    /// Source labels seen in the checked argument in that run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observed_labels: Vec<String>,
    /// Stable content identity, hex SHA-256. Binary results hash the
    /// containing function's bytes; source results hash path, function,
    /// sink and slot.
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckCoverage {
    pub id: String,
    pub leads: usize,
    pub unknowns: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SastCoverage {
    pub files: usize,
    pub functions: usize,
    pub sink_sites: usize,
    pub results: usize,
    pub by_check: Vec<CheckCoverage>,
    pub unknowns_by_reason: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileReport {
    pub path: String,
    pub language: Language,
    pub functions: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub parse_warnings: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SastBudgets {
    /// Interprocedural fixpoint rounds.
    pub max_iterations: usize,
    /// Abstract alternatives kept per value before collapsing to unknown.
    pub max_atoms: usize,
    /// Loop body passes per loop.
    pub max_loop_passes: usize,
}

impl Default for SastBudgets {
    fn default() -> Self {
        Self {
            max_iterations: 8,
            max_atoms: 16,
            max_loop_passes: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SastReport {
    pub schema: &'static str,
    /// Always "leads": candidates for review, never verdicts.
    pub nature: &'static str,
    pub mode: SastMode,
    pub languages: Vec<Language>,
    pub checks: Vec<CheckSpec>,
    pub results: Vec<CheckResult>,
    pub coverage: SastCoverage,
    pub budgets: SastBudgets,
    pub files: Vec<FileReport>,
    /// L2: source ↔ binary function matches (binary + source mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_matches: Option<super::matcher::FunctionMatchReport>,
    /// L1: source ↔ binary finding and call-site diff (binary + source mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<super::diff::SourceBinaryDiff>,
    /// L3: bounded concrete differential equivalence (when `--verify-equiv`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equivalence: Option<super::equiv::EquivalenceReport>,
}
