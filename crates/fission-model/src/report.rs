//! What the analysis of one file says, and how findings are ordered and bounded.
//!
//! Every string that came from a file is escaped when it enters the report.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::limits::PRINTED_STRING_BYTES;
use crate::sanitize::{Clipped, escape_clipped};

/// What loading the file would do, as far as the analysis can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A known-dangerous import, call or path.
    Dangerous,
    /// Neither shown dangerous nor shown to match the narrow benign description.
    Unknown,
    /// The whole file matches the narrow benign description.
    NoKnownRisk,
}

/// Whether the whole file was analyzed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Complete,
    Incomplete,
}

#[derive(Clone, Debug, Serialize)]
pub struct Coverage {
    pub state: CoverageState,
    /// Why coverage is incomplete, each reason once.
    pub reasons: Vec<String>,
}

/// The order is the order findings are listed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Dangerous,
    Warning,
    Info,
}

/// Where in the file a finding is.
#[derive(Clone, Debug, Serialize)]
pub struct Location {
    /// The archive member, when the file is an archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// The byte offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Stable identifier.
    pub id: &'static str,
    pub severity: Severity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

/// The rows of a list that are shown, and how many there are in all.
#[derive(Clone, Debug, Serialize)]
pub struct Listing<T> {
    pub total: u64,
    /// The index of the first item.
    pub offset: u64,
    pub items: Vec<T>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TensorEntry {
    pub name: String,
    pub dtype: String,
    /// The dimensions in the order the file stores them.
    pub shape: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Where the data starts, counted from the start of the tensor data
    /// ([`ContainerInfo::data_offset`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Whether `name` or `dtype` leaves part of the file's text out.
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MetadataEntry {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    /// The number of elements of an array.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// Whether `key` or `value` leaves part of the file's text out.
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DtypeCount {
    pub dtype: String,
    pub tensors: u64,
    pub parameters: u64,
    pub bytes: u64,
}

/// Totals over every tensor and metadata entry, listed or not.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub tensors: u64,
    pub parameters: u64,
    pub tensor_bytes: u64,
    pub metadata_entries: u64,
    pub dtypes: Vec<DtypeCount>,
}

/// The container layout.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ContainerInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_order: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alignment: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub format: String,
    /// The length of the file in bytes.
    pub size: u64,
    pub verdict: Verdict,
    pub coverage: Coverage,
    pub findings: Listing<Finding>,
    pub summary: Summary,
    pub container: ContainerInfo,
    pub tensors: Listing<TensorEntry>,
    pub metadata: Listing<MetadataEntry>,
}

/// How much of a report is listed.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The index of the first tensor and metadata row.
    pub offset: u64,
    /// The most tensor rows, and the most metadata rows.
    pub limit: usize,
    /// The most findings listed for one identifier.
    pub findings_limit: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 50,
            findings_limit: 50,
        }
    }
}

/// The most dtypes the format does not name that get their own summary row.
const UNKNOWN_DTYPE_ROWS: usize = 16;
/// The summary row of the dtypes past those.
const OTHER_DTYPES: &str = "(other)";

/// A tensor as an analyzer describes it. The strings are file text.
pub(crate) struct Tensor<'a> {
    pub(crate) name: &'a str,
    pub(crate) dtype: &'a str,
    /// Whether the format names this dtype. A file can make up any number of
    /// others, so only a few of those get a summary row.
    pub(crate) known_dtype: bool,
    pub(crate) shape: &'a [u64],
    pub(crate) parameters: Option<u64>,
    pub(crate) bytes: Option<u64>,
    pub(crate) offset: Option<u64>,
    /// Whether `name` already leaves part of the name out.
    pub(crate) truncated: bool,
}

/// A metadata entry as an analyzer describes it. The strings are file text.
pub(crate) struct Metadata<'a> {
    pub(crate) key: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) value: &'a str,
    pub(crate) count: Option<u64>,
    /// Whether `key` or `value` already leaves part of the file's text out.
    pub(crate) truncated: bool,
}

/// Collects a report. Totals are kept for everything, rows only for the window
/// the [`Options`] ask for, and findings past the per-identifier limit are
/// counted and dropped as they come, so a hostile file cannot make the lists
/// grow.
pub(crate) struct ReportBuilder {
    format: String,
    size: u64,
    offset: u64,
    limit: u64,
    findings_limit: usize,
    findings: BTreeMap<(Severity, &'static str), Vec<Finding>>,
    findings_total: u64,
    reasons: Vec<String>,
    summary: Summary,
    dtypes: BTreeMap<String, DtypeCount>,
    unknown_dtype_rows: usize,
    container: ContainerInfo,
    tensors: Vec<TensorEntry>,
    metadata: Vec<MetadataEntry>,
}

impl ReportBuilder {
    pub(crate) fn new(format: &str, size: u64, options: &Options) -> Self {
        Self {
            format: format.to_string(),
            size,
            offset: options.offset,
            limit: u64::try_from(options.limit).unwrap_or(u64::MAX),
            findings_limit: options.findings_limit,
            findings: BTreeMap::new(),
            findings_total: 0,
            reasons: Vec::new(),
            summary: Summary::default(),
            dtypes: BTreeMap::new(),
            unknown_dtype_rows: 0,
            container: ContainerInfo::default(),
            tensors: Vec::new(),
            metadata: Vec::new(),
        }
    }

    pub(crate) fn container(&mut self) -> &mut ContainerInfo {
        &mut self.container
    }

    /// Whether the row with this index is in the window that is listed.
    fn listed(&self, index: u64) -> bool {
        index
            .checked_sub(self.offset)
            .is_some_and(|past| past < self.limit)
    }

    /// Count a tensor, and list it if it is in the window.
    pub(crate) fn tensor(&mut self, tensor: &Tensor<'_>) {
        let Clipped {
            text: dtype,
            truncated: dtype_cut,
        } = escape_clipped(tensor.dtype, PRINTED_STRING_BYTES);
        if self.listed(self.summary.tensors) {
            let name = escape_clipped(tensor.name, PRINTED_STRING_BYTES);
            self.tensors.push(TensorEntry {
                name: name.text,
                dtype: dtype.clone(),
                shape: tensor.shape.to_vec(),
                parameters: tensor.parameters,
                bytes: tensor.bytes,
                offset: tensor.offset,
                truncated: tensor.truncated || name.truncated || dtype_cut,
            });
        }
        let parameters = tensor.parameters.unwrap_or(0);
        let bytes = tensor.bytes.unwrap_or(0);
        let summary = &mut self.summary;
        summary.tensors += 1;
        summary.parameters = summary.parameters.saturating_add(parameters);
        summary.tensor_bytes = summary.tensor_bytes.saturating_add(bytes);

        let own_row = tensor.known_dtype || self.dtypes.contains_key(&dtype);
        let row = if own_row {
            dtype
        } else if self.unknown_dtype_rows < UNKNOWN_DTYPE_ROWS {
            self.unknown_dtype_rows += 1;
            dtype
        } else {
            OTHER_DTYPES.to_string()
        };
        let count = self.dtypes.entry(row).or_insert_with_key(|row| DtypeCount {
            dtype: row.clone(),
            tensors: 0,
            parameters: 0,
            bytes: 0,
        });
        count.tensors += 1;
        count.parameters = count.parameters.saturating_add(parameters);
        count.bytes = count.bytes.saturating_add(bytes);
    }

    /// Count a metadata entry, and list it if it is in the window.
    pub(crate) fn metadata(&mut self, entry: &Metadata<'_>) {
        if self.listed(self.summary.metadata_entries) {
            let key = escape_clipped(entry.key, PRINTED_STRING_BYTES);
            let value = escape_clipped(entry.value, PRINTED_STRING_BYTES);
            self.metadata.push(MetadataEntry {
                key: key.text,
                kind: entry.kind.to_string(),
                value: value.text,
                count: entry.count,
                truncated: entry.truncated || key.truncated || value.truncated,
            });
        }
        self.summary.metadata_entries += 1;
    }

    /// Record a finding. `message` and the member name may hold file text.
    pub(crate) fn finding(
        &mut self,
        id: &'static str,
        severity: Severity,
        message: &str,
        location: Option<Location>,
    ) {
        self.findings_total += 1;
        let kept = self.findings.entry((severity, id)).or_default();
        let offset = location.as_ref().and_then(|at| at.offset);
        let index = kept.partition_point(|earlier| offset_of(earlier) <= offset);
        if index >= self.findings_limit {
            return;
        }
        let location = location.map(|at| Location {
            member: at.member.as_deref().map(printed),
            offset: at.offset,
        });
        kept.insert(
            index,
            Finding {
                id,
                severity,
                message: printed(message),
                location,
            },
        );
        kept.truncate(self.findings_limit);
    }

    /// Record why part of the file was not analyzed.
    pub(crate) fn incomplete(&mut self, reason: &str) {
        let reason = printed(reason);
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    pub(crate) fn finish(self) -> Report {
        let state = if self.reasons.is_empty() {
            CoverageState::Complete
        } else {
            CoverageState::Incomplete
        };
        Report {
            format: self.format,
            size: self.size,
            // No verdict is earned before the pickle machine exists.
            verdict: Verdict::Unknown,
            coverage: Coverage {
                state,
                reasons: self.reasons,
            },
            findings: Listing {
                total: self.findings_total,
                offset: 0,
                items: self.findings.into_values().flatten().collect(),
            },
            tensors: Listing {
                total: self.summary.tensors,
                offset: self.offset,
                items: self.tensors,
            },
            metadata: Listing {
                total: self.summary.metadata_entries,
                offset: self.offset,
                items: self.metadata,
            },
            summary: Summary {
                dtypes: self.dtypes.into_values().collect(),
                ..self.summary
            },
            container: self.container,
        }
    }
}

fn offset_of(finding: &Finding) -> Option<u64> {
    finding.location.as_ref().and_then(|at| at.offset)
}

fn printed(text: &str) -> String {
    escape_clipped(text, PRINTED_STRING_BYTES).text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(offset: u64) -> Option<Location> {
        Some(Location {
            member: None,
            offset: Some(offset),
        })
    }

    fn listed(report: &Report) -> Vec<(&'static str, Option<u64>)> {
        report
            .findings
            .items
            .iter()
            .map(|finding| {
                let offset = finding.location.as_ref().and_then(|at| at.offset);
                (finding.id, offset)
            })
            .collect()
    }

    #[test]
    fn findings_are_ordered_by_severity_id_and_offset() {
        let mut builder = ReportBuilder::new("gguf", 10, &Options::default());
        builder.finding("b-warning", Severity::Warning, "w", None);
        builder.finding("a-info", Severity::Info, "i", None);
        builder.finding("z-danger", Severity::Dangerous, "d", None);
        builder.finding("a-warning", Severity::Warning, "w", at(9));
        builder.finding("a-warning", Severity::Warning, "w", at(3));
        let report = builder.finish();
        assert_eq!(report.findings.total, 5);
        assert_eq!(
            listed(&report),
            [
                ("z-danger", None),
                ("a-warning", Some(3)),
                ("a-warning", Some(9)),
                ("b-warning", None),
                ("a-info", None),
            ]
        );
    }

    #[test]
    fn repeats_of_one_id_past_the_limit_are_counted_but_not_listed() {
        let options = Options {
            findings_limit: 2,
            ..Options::default()
        };
        let mut builder = ReportBuilder::new("gguf", 10, &options);
        for offset in [5, 1, 3] {
            builder.finding("repeated", Severity::Warning, "w", at(offset));
        }
        builder.finding("single", Severity::Warning, "w", None);
        let report = builder.finish();
        assert_eq!(report.findings.total, 4);
        assert_eq!(
            listed(&report),
            [
                ("repeated", Some(1)),
                ("repeated", Some(3)),
                ("single", None)
            ]
        );
    }

    #[test]
    fn file_text_in_a_finding_is_escaped_and_a_reason_is_not_repeated() {
        let mut builder = ReportBuilder::new("gguf", 10, &Options::default());
        let location = Some(Location {
            member: Some("m\n".to_string()),
            offset: None,
        });
        builder.finding("x", Severity::Warning, "key \u{9b}", location);
        builder.incomplete("cut short");
        builder.incomplete("cut short");
        let report = builder.finish();
        assert_eq!(report.coverage.state, CoverageState::Incomplete);
        assert_eq!(report.coverage.reasons, ["cut short"]);
        let finding = &report.findings.items[0];
        assert_eq!(finding.message, "key \\u{9b}");
        let member = finding
            .location
            .as_ref()
            .and_then(|at| at.member.as_deref());
        assert_eq!(member, Some("m\\n"));
    }

    #[test]
    fn a_new_report_is_unknown_and_complete() {
        let options = Options {
            offset: 7,
            ..Options::default()
        };
        let report = ReportBuilder::new("gguf", 10, &options).finish();
        assert_eq!(report.format, "gguf");
        assert_eq!(report.size, 10);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(report.coverage.state, CoverageState::Complete);
        assert_eq!(report.tensors.offset, 7);
        assert_eq!(report.metadata.offset, 7);
        assert_eq!(report.findings.total, 0);
    }
}
