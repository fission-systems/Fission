//! Static DIE rule model.

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// A single statically matchable rule within a DIE signature.
#[derive(Debug, Clone, Deserialize, Serialize, Archive, RkyvDeserialize, RkyvSerialize)]
#[serde(tag = "type")]
pub enum SignatureRule {
    #[serde(rename = "section_name")]
    SectionName { name: String },

    #[serde(rename = "string")]
    StringMatch { value: String },

    #[serde(rename = "ep_pattern")]
    EpPattern {
        arch: Option<String>,
        pattern: String,
        #[serde(default)]
        offset: Option<usize>,
    },

    #[serde(rename = "file_pattern")]
    FilePattern {
        pattern: String,
        #[serde(default)]
        offset: Option<usize>,
        #[serde(default)]
        from_end: bool,
    },

    #[serde(rename = "overlay_pattern")]
    OverlayPattern {
        pattern: String,
        #[serde(default)]
        offset: Option<usize>,
    },

    #[serde(rename = "overlay_present")]
    OverlayPresent { present: bool },

    #[serde(rename = "section_count")]
    SectionCount { op: CompareOp, value: usize },

    #[serde(rename = "section_numeric")]
    SectionNumeric {
        selector: SectionSelector,
        field: SectionNumericField,
        op: CompareOp,
        value: u64,
    },

    #[serde(rename = "section_entropy")]
    SectionEntropy {
        selector: SectionSelector,
        op: CompareOp,
        value: f64,
    },

    #[serde(rename = "overlay_entropy")]
    OverlayEntropy { op: CompareOp, value: f64 },

    #[serde(rename = "import")]
    Import { function: String },

    #[serde(rename = "rich_header")]
    RichHeader { present: bool },
}

impl SignatureRule {
    /// Whether a match of this primitive says something about how the file
    /// itself is laid out: bytes at its entry point or at a fixed file or
    /// overlay offset, or a section the file declares.
    ///
    /// The rest are true of a file for reasons that have nothing to do with
    /// its layout. A literal matched anywhere in the bytes (the extractor
    /// drops the offset and size a DIE `findString` call is scoped to), an
    /// imported name (the extractor drops the descriptor index, slot and
    /// thunk count a script checks it against), the section count, a
    /// section-size comparison or the presence of a Rich header: each holds
    /// for a file that merely *mentions* a packer, or calls `LoadLibraryA`
    /// like nearly every PE does.
    ///
    /// Section entropy and overlay entropy describe the layout too, but only
    /// a lower bound says what a packer leaves behind (compressed bytes); an
    /// upper bound holds for ordinary code and data.
    #[must_use]
    pub fn is_layout_anchored(&self) -> bool {
        match self {
            Self::EpPattern { .. }
            | Self::FilePattern { .. }
            | Self::OverlayPattern { .. }
            | Self::SectionName { .. } => true,
            Self::SectionEntropy { op, .. } | Self::OverlayEntropy { op, .. } => {
                matches!(op, CompareOp::Gt | CompareOp::Ge)
            }
            Self::StringMatch { .. }
            | Self::Import { .. }
            | Self::OverlayPresent { .. }
            | Self::SectionCount { .. }
            | Self::SectionNumeric { .. }
            | Self::RichHeader { .. } => false,
        }
    }
}

/// A complete DIE signature after static primitive extraction.
#[derive(Debug, Clone, Deserialize, Serialize, Archive, RkyvDeserialize, RkyvSerialize)]
pub struct Signature {
    pub name: String,
    #[serde(rename = "type")]
    pub sig_type: String,
    pub rules: Vec<SignatureRule>,
    #[serde(default)]
    pub source_format: Option<String>,
    #[serde(default)]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unsupported_rule_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(
    Debug,
    Clone,
    Copy,
    Deserialize,
    Serialize,
    PartialEq,
    Eq,
    Hash,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(
    Debug,
    Clone,
    Deserialize,
    Serialize,
    PartialEq,
    Eq,
    Hash,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SectionSelector {
    Index(usize),
    Last,
    Name(String),
}

#[derive(
    Debug,
    Clone,
    Copy,
    Deserialize,
    Serialize,
    PartialEq,
    Eq,
    Hash,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SectionNumericField {
    FileSize,
    VirtualSize,
    FileOffset,
}
