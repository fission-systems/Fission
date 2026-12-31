//! `fission_cli model`: what a model file is, what it holds and what in it
//! looks wrong, read from the file without loading it. `info` on a model file
//! prints the summary of the same report.
//!
//! The analysis, its bounds and the escaping of the file's strings are
//! `fission-model`'s. This module opens the file, tells the contract's errors
//! apart and prints the report.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::{Context, Result};
use fission_model::{
    AnalyzeError, ContainerInfo, Coverage, CoverageState, Finding, Listing, Options, Report,
    Severity, Summary, Verdict,
};
use serde::Serialize;

use crate::cli::args::ModelArgs;
use crate::cli::contract::mark_input_read_error;
use crate::cli::output::escape_for_terminal;

/// The `data` of `model`.
#[derive(Serialize)]
struct ModelData<'a> {
    path: String,
    #[serde(flatten)]
    report: &'a Report,
}

/// The `data` of `info` on a model file: the report without its rows.
#[derive(Serialize)]
struct InfoData<'a> {
    path: String,
    format: &'a str,
    size: u64,
    verdict: Verdict,
    coverage: &'a Coverage,
    findings: &'a Listing<Finding>,
    summary: &'a Summary,
}

pub(super) fn run(args: &ModelArgs) -> Result<()> {
    let options = Options {
        offset: args.offset,
        limit: args.limit,
        ..Options::default()
    };
    let report = analyze(&args.binary, &options)?;
    if args.json {
        print_json(&ModelData {
            path: args.binary.display().to_string(),
            report: &report,
        })
    } else {
        print_text(&full_text(&args.binary, &report))
    }
}

/// Analyze the file at `path`, which has to be a regular file.
pub(super) fn analyze(path: &Path, options: &Options) -> Result<Report> {
    let unreadable = || format!("failed to read input `{}`", path.display());
    let metadata = std::fs::metadata(path)
        .map_err(mark_input_read_error)
        .with_context(unreadable)?;
    if !metadata.is_file() {
        // Not opened: opening a pipe waits for a writer. Both kinds are
        // reported as `input_not_found`.
        let kind = if metadata.is_dir() {
            io::ErrorKind::IsADirectory
        } else {
            io::ErrorKind::NotFound
        };
        return Err(
            mark_input_read_error(io::Error::new(kind, "not a regular file")).context(unreadable()),
        );
    }
    match fission_model::analyze_file(path, options) {
        Ok(report) => Ok(report),
        Err(AnalyzeError::Io(error)) => Err(mark_input_read_error(error).context(unreadable())),
        Err(error @ AnalyzeError::NotAModel) => {
            Err(anyhow::Error::new(error).context(format!("cannot report on `{}`", path.display())))
        }
    }
}

/// What `info` prints for a model file: verdict, coverage, findings and totals.
pub(super) fn print_info_summary(path: &Path, report: &Report, json: bool) -> Result<()> {
    if json {
        return print_json(&InfoData {
            path: path.display().to_string(),
            format: &report.format,
            size: report.size,
            verdict: report.verdict,
            coverage: &report.coverage,
            findings: &report.findings,
            summary: &report.summary,
        });
    }
    let mut out = summary_text(path, report);
    out.push_str("\nRun `fission_cli model <file>` for the tensors and the metadata.\n");
    print_text(&out)
}

fn print_json(data: &impl Serialize) -> Result<()> {
    let mut text = serde_json::to_string_pretty(data)?;
    text.push('\n');
    print_text(&text)
}

/// A reader that closed the pipe has what it wanted.
fn print_text(text: &str) -> Result<()> {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error.into()),
        _ => Ok(()),
    }
}

// The strings that came from the file are escaped already; only the path the
// caller gave is escaped here. Writing into a `String` does not fail.

/// Verdict and coverage first, then findings and totals: what `info` and
/// `model` share.
fn summary_text(path: &Path, report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Verdict: {}", verdict_name(report.verdict));
    let _ = writeln!(out, "Coverage: {}", coverage_name(report.coverage.state));
    for reason in &report.coverage.reasons {
        let _ = writeln!(out, "  - {reason}");
    }
    let shown = path.display().to_string();
    let _ = writeln!(out, "File: {}", escape_for_terminal(&shown));
    let _ = writeln!(out, "Format: {}, {} bytes", report.format, report.size);
    let _ = write!(out, "{}", container_line(&report.container));

    let findings = &report.findings;
    let _ = writeln!(out, "\nFindings: {}", findings.total);
    for finding in &findings.items {
        let at = finding
            .location
            .as_ref()
            .and_then(|location| location.offset)
            .map_or_else(String::new, |offset| format!(" at {offset:#x}"));
        let _ = writeln!(
            out,
            "  [{}] {}{at}: {}",
            severity_name(finding.severity),
            finding.id,
            finding.message
        );
    }
    let unlisted = findings
        .total
        .saturating_sub(u64::try_from(findings.items.len()).unwrap_or(u64::MAX));
    if unlisted > 0 {
        let _ = writeln!(out, "  {unlisted} more findings not listed");
    }

    let totals = &report.summary;
    let _ = writeln!(
        out,
        "\nSummary: {} tensors, {} parameters, {} tensor bytes, {} metadata entries",
        totals.tensors, totals.parameters, totals.tensor_bytes, totals.metadata_entries
    );
    for dtype in &totals.dtypes {
        let _ = writeln!(
            out,
            "  {}: {} tensors, {} parameters, {} bytes",
            dtype.dtype, dtype.tensors, dtype.parameters, dtype.bytes
        );
    }
    out
}

fn full_text(path: &Path, report: &Report) -> String {
    let mut out = summary_text(path, report);

    let tensors = &report.tensors;
    if tensors.total > 0 {
        let _ = writeln!(out, "\nTensors (from {}):", tensors.offset);
        for tensor in &tensors.items {
            let at = tensor
                .offset
                .map_or_else(String::new, |offset| format!("  data+{offset:#x}"));
            let bytes = tensor
                .bytes
                .map_or_else(String::new, |bytes| format!("  {bytes} bytes"));
            let _ = writeln!(
                out,
                "  {}  {:?}{bytes}{at}  {}{}",
                tensor.dtype,
                tensor.shape,
                tensor.name,
                cut_mark(tensor.truncated)
            );
        }
        left_out(&mut out, tensors, ["tensor", "tensors"]);
    }

    let metadata = &report.metadata;
    if metadata.total > 0 {
        let _ = writeln!(out, "\nMetadata (from {}):", metadata.offset);
        for entry in &metadata.items {
            let count = entry
                .count
                .map_or_else(String::new, |count| format!(", {count} elements"));
            let _ = writeln!(
                out,
                "  {} ({}{count}) = {}{}",
                entry.key,
                entry.kind,
                entry.value,
                cut_mark(entry.truncated)
            );
        }
        left_out(&mut out, metadata, ["metadata entry", "metadata entries"]);
    }
    out
}

/// How many rows `--offset` and `--limit` left out, if any.
fn left_out<T>(out: &mut String, listing: &Listing<T>, [one, many]: [&str; 2]) {
    let unlisted = listing
        .total
        .saturating_sub(u64::try_from(listing.items.len()).unwrap_or(u64::MAX));
    if unlisted > 0 {
        let what = if unlisted == 1 { one } else { many };
        let _ = writeln!(
            out,
            "  {unlisted} more {what} not listed (see --offset and --limit)"
        );
    }
}

fn cut_mark(truncated: bool) -> &'static str {
    if truncated { "  (cut)" } else { "" }
}

fn container_line(container: &ContainerInfo) -> String {
    let fields: Vec<String> = [
        container
            .version
            .map(|version| format!("version {version}")),
        container.byte_order.map(|order| format!("{order}-endian")),
        container
            .header_bytes
            .map(|bytes| format!("header {bytes} bytes")),
        container
            .data_offset
            .map(|offset| format!("data at {offset:#x}")),
        container
            .alignment
            .map(|alignment| format!("alignment {alignment}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if fields.is_empty() {
        String::new()
    } else {
        format!("Container: {}\n", fields.join(", "))
    }
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Dangerous => "dangerous",
        Verdict::Unknown => "unknown",
        Verdict::NoKnownRisk => "no_known_risk",
    }
}

fn coverage_name(state: CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "complete",
        CoverageState::Incomplete => "incomplete",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Dangerous => "dangerous",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}
