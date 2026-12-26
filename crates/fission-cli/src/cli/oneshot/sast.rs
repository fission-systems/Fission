//! `fission_cli sast`: multi-language source SAST and binary SAST with
//! optional source context (`fission-static::analysis::sast`).
//!
//! Dispatch and rendering only; parsing, analysis, checks and SARIF
//! serialization are owned by `fission-static`.

use anyhow::{Context, Result, anyhow};
use fission_evidence::{Entity, ImageBytes, Predicate, Value};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::call_leads::{
    LeadsBudgets, LeadsQuery, SinkSpec, SourceSpec, analyze_call_leads,
};
use fission_static::analysis::sast::binary::analyze_binary_leads;
use fission_static::analysis::sast::engine::SastQuery;
use fission_static::analysis::sast::ir::Language;
use fission_static::analysis::sast::model::{
    CheckResult, FindingOrigin, OriginFact, ResultTier, SastReport,
};
use fission_static::analysis::sast::sarif::{SarifProfile, render_sarif};
use fission_static::analysis::sast::{SastError, analyze_sast_path, frontends, load_source_units};
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;

use crate::cli::args::SastArgs;

enum OutputFormat {
    Text,
    Json,
    Sarif,
}

pub(crate) fn run(args: &SastArgs) -> Result<()> {
    let language_override = match args.language.as_deref() {
        Some(text) => Some(
            Language::from_cli(text)
                .filter(|language| *language != Language::Binary)
                .ok_or_else(|| {
                    anyhow!(
                        "unsupported source language `{text}` (expected c, cpp, rust or python)"
                    )
                })?,
        ),
        None => None,
    };
    let query = build_query(args)?;
    let format = output_format(args)?;

    let (report, artifact_uri) = if args.source_dir.is_some() || !is_source_input(&args.path) {
        if args.path.is_dir() {
            return Err(anyhow!(
                "{}: --source-dir needs a binary path, not a directory",
                args.path.display()
            ));
        }
        let binary = super::load::load_program(&super::load::LoadRequest {
            path: &args.path,
            flags: &args.load,
            unpack: true,
            archive_listing: false,
            require_resources: true,
            verbose: args.verbose,
        })?
        .program()?
        .binary;
        let source_units = match &args.source_dir {
            Some(dir) => Some(load_source_units(dir, language_override).map_err(sast_error)?),
            None => None,
        };
        let leads_query = LeadsQuery {
            sinks: query.sinks.clone(),
            sources: query.sources.clone(),
            budgets: LeadsBudgets {
                max_depth: args.max_depth,
                max_flows: args.max_flows,
                max_callers: args.max_callers,
                ..LeadsBudgets::default()
            },
        };
        let leads =
            analyze_call_leads(&binary, &leads_query).map_err(|error| anyhow!("sast: {error}"))?;
        let mut report = analyze_binary_leads(&binary, &leads, &query, source_units.as_deref());
        if args.verify_equiv {
            let (Some(units), Some(matches)) = (source_units.as_deref(), &report.function_matches)
            else {
                return Err(anyhow!(
                    "--verify-equiv requires --source-dir DIR alongside a binary input"
                ));
            };
            report.equivalence = Some(super::sast_equiv::verify_equivalence(
                &binary, units, matches,
            )?);
        }
        if let Some(store_path) = &args.evidence {
            let applied = apply_evidence_to_report(&mut report, &binary, store_path)?;
            tracing::info!("evidence: {applied} result(s) upgraded to observed");
        }
        (report, Some(args.path.to_string_lossy().into_owned()))
    } else {
        if args.evidence.is_some() {
            return Err(anyhow!(
                "--evidence needs a binary input; source results have no emulator run to match"
            ));
        }
        if args.verify_equiv {
            return Err(anyhow!(
                "--verify-equiv needs a binary input and --source-dir DIR"
            ));
        }
        let report =
            analyze_sast_path(&args.path, language_override, &query).map_err(sast_error)?;
        (report, None)
    };

    let mut output = String::new();
    match format {
        OutputFormat::Text => write_text(&mut output, &report)?,
        OutputFormat::Json => {
            output = serde_json::to_string_pretty(&report).context("serialize sast JSON")?;
            output.push('\n');
        }
        OutputFormat::Sarif => {
            let profile = SarifProfile::parse(&args.sarif_profile).ok_or_else(|| {
                anyhow!(
                    "unknown --sarif-profile `{}` (expected default or github)",
                    args.sarif_profile
                )
            })?;
            output =
                render_sarif(&report, artifact_uri.as_deref(), profile).context("render SARIF")?;
        }
    }
    if let Some(path) = &args.output {
        std::fs::write(path, output).with_context(|| format!("cannot write {}", path.display()))?;
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(output.as_bytes())?;
    }
    Ok(())
}

fn sast_error(error: SastError) -> anyhow::Error {
    anyhow!("sast: {error}")
}

fn build_query(args: &SastArgs) -> Result<SastQuery> {
    let sinks = args
        .sinks
        .iter()
        .map(|text| {
            text.parse::<SinkSpec>()
                .map_err(|error| anyhow!("--sink {text}: {error}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let sources = args
        .sources
        .iter()
        .map(|text| {
            text.parse::<SourceSpec>()
                .map_err(|error| anyhow!("--source {text}: {error}"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(SastQuery::with_overrides(
        !args.no_default_sinks,
        sinks,
        !args.no_default_sources,
        sources,
    ))
}

fn output_format(args: &SastArgs) -> Result<OutputFormat> {
    if args.json {
        if let Some(format) = args.format.as_deref()
            && !format.eq_ignore_ascii_case("json")
        {
            return Err(anyhow!(
                "--json conflicts with --format {format}; pick one output format"
            ));
        }
        return Ok(OutputFormat::Json);
    }
    match args
        .format
        .as_deref()
        .unwrap_or("text")
        .to_ascii_lowercase()
        .as_str()
    {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        other => Err(anyhow!(
            "unknown --format `{other}` (expected text, json or sarif)"
        )),
    }
}

fn is_source_input(path: &Path) -> bool {
    if path.is_dir() {
        return true;
    }
    if !path.is_file() {
        return false;
    }
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(frontends::is_source_extension)
    {
        return true;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.contains(&0) {
        return false;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    frontends::detect_language(path, Some(&text)).is_some()
}

/// Upgrade binary results to tier `observed` when the evidence ledger holds
/// a taint claim for the same call site, sink and inspected argument slot.
pub(crate) fn apply_evidence_to_report(
    report: &mut SastReport,
    binary: &LoadedBinary,
    store_path: &Path,
) -> Result<usize> {
    let ledger = fission_analysis_kernel::store::load(store_path)
        .map_err(|error| anyhow!("evidence store {}: {error}", store_path.display()))?;
    let image = fission_analysis_kernel::ImageView::new(binary)
        .map_err(|error| anyhow!("evidence image: {error}"))?;
    let identity = image.identity().clone();
    let mut applied = 0usize;
    for (id, claim) in ledger.claims() {
        if claim.predicate != Predicate::TaintedSinkArgument {
            continue;
        }
        let Value::TaintedSinkArgument {
            call_site_offset,
            sink,
            slot,
            labels,
            ..
        } = &claim.value
        else {
            continue;
        };
        let Entity::Function(function) = &claim.entity else {
            continue;
        };
        if function.image != identity {
            continue;
        }
        let Some(address) = image.address_of(*call_site_offset) else {
            continue;
        };
        let address_text = format!("0x{address:x}");
        for result in &mut report.results {
            if result.origin != FindingOrigin::Binary {
                continue;
            }
            if result.location.address.as_deref() != Some(address_text.as_str()) {
                continue;
            }
            if result.sink != *sink || !result.slots.contains(slot) {
                continue;
            }
            result.tier = ResultTier::Observed;
            result.evidence_id = Some(id.to_string());
            let mut labels = labels.clone();
            labels.sort();
            labels.dedup();
            result.observed_labels = labels;
            applied += 1;
        }
    }
    Ok(applied)
}

fn write_text(out: &mut String, report: &SastReport) -> Result<()> {
    let languages: Vec<&str> = report.languages.iter().map(|lang| lang.as_str()).collect();
    writeln!(
        out,
        "sast: mode={} languages=[{}] files={} functions={} sink_sites={} results={} (leads for review, not verdicts)",
        serde_json::to_value(report.mode)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "?".to_string()),
        languages.join(","),
        report.coverage.files,
        report.coverage.functions,
        report.coverage.sink_sites,
        report.coverage.results
    )?;
    for row in &report.coverage.by_check {
        if row.leads > 0 || row.unknowns > 0 {
            writeln!(
                out,
                "  check {}: {} lead(s), {} unknown(s)",
                row.id, row.leads, row.unknowns
            )?;
        }
    }
    for result in &report.results {
        write_result(out, result)?;
    }
    if let Some(matches) = &report.function_matches {
        writeln!(
            out,
            "\nfunction_matches: matched={} (symbol={}, structural={}, changed={}) source_only={} binary_only={}",
            matches.summary.matched,
            matches.summary.symbol_matched,
            matches.summary.structural_matched,
            matches.summary.changed,
            matches.summary.source_only,
            matches.summary.binary_only
        )?;
        for m in &matches.matched {
            if matches!(
                m.status,
                fission_static::analysis::sast::matcher::MatchStatus::Changed
            ) || matches!(
                m.match_kind,
                fission_static::analysis::sast::matcher::MatchKind::Structural
            ) {
                writeln!(
                    out,
                    "  {}:{} <-> {} ({:?}, {:?}, score={}bps{})",
                    m.source_file,
                    m.source_name,
                    m.binary_address,
                    m.match_kind,
                    m.status,
                    m.score_bps,
                    if m.ambiguous { ", ambiguous" } else { "" }
                )?;
            }
        }
    }
    if let Some(diff) = &report.diff {
        writeln!(
            out,
            "\ndiff: findings(matched={}, source_only={}, binary_only={}) calls(matched={}, source_only={}, binary_only={}, count_changed={})",
            diff.findings_summary.matched,
            diff.findings_summary.source_only,
            diff.findings_summary.binary_only,
            diff.calls_summary.matched,
            diff.calls_summary.source_only,
            diff.calls_summary.binary_only,
            diff.calls_summary.count_changed
        )?;
        for f in &diff.findings_source_only {
            writeln!(
                out,
                "  source_only: {} {} [{}] ({})",
                f.check,
                f.sink,
                f.function.as_deref().unwrap_or("?"),
                f.reason
            )?;
        }
        for f in &diff.findings_binary_only {
            writeln!(
                out,
                "  binary_only: {} {} [{}] ({})",
                f.check,
                f.sink,
                f.function.as_deref().unwrap_or("?"),
                f.reason
            )?;
        }
    }
    if let Some(equiv) = &report.equivalence {
        writeln!(
            out,
            "\nequivalence ({}): equivalent={} diverged={} unknown={} checked_runs={}",
            equiv.method,
            equiv.summary.equivalent,
            equiv.summary.diverged,
            equiv.summary.unknown,
            equiv.summary.total_checked_runs
        )?;
        for r in &equiv.results {
            writeln!(
                out,
                "  {} <-> {}: {:?} ({}/{} runs{})",
                r.source_name,
                r.binary_address,
                r.verdict,
                r.checked_runs,
                r.total_vectors,
                r.reason
                    .as_deref()
                    .map_or_else(String::new, |reason| format!(", reason={reason}"))
            )?;
            if let Some(cex) = &r.counterexample {
                writeln!(
                    out,
                    "    counterexample inputs={:?} source={:?} binary={:?}",
                    cex.inputs, cex.source, cex.binary
                )?;
            }
        }
    }
    Ok(())
}

fn write_result(out: &mut String, result: &CheckResult) -> Result<()> {
    let location = match (&result.location.file, result.location.line) {
        (Some(file), Some(line)) => {
            format!("{file}:{line}:{}", result.location.column.unwrap_or(1))
        }
        (Some(file), None) => file.clone(),
        _ => result
            .location
            .address
            .clone()
            .unwrap_or_else(|| "?".to_string()),
    };
    let tier = match result.tier {
        ResultTier::Lead => "lead",
        ResultTier::Unknown => "unknown",
        ResultTier::Observed => "observed",
    };
    writeln!(
        out,
        "\n{location}  {}  {}  [{}]  {}",
        result.check, result.sink, tier, result.basis
    )?;
    if let Some(function) = &result.function {
        writeln!(out, "  function: {function}")?;
    }
    if let Some(reason) = &result.reason {
        writeln!(out, "  reason: {reason}")?;
    }
    if let Some(evidence_id) = &result.evidence_id {
        writeln!(
            out,
            "  evidence: {evidence_id} labels=[{}]",
            result.observed_labels.join(",")
        )?;
    }
    for argument in &result.arguments {
        let origins: Vec<String> = argument.origins.iter().map(origin_text).collect();
        writeln!(
            out,
            "  arg{}: {}",
            argument.slot,
            if origins.is_empty() {
                "?".to_string()
            } else {
                origins.join(" | ")
            }
        )?;
    }
    if let (Some(file), Some(line), Some(column)) = (
        result
            .source_location
            .as_ref()
            .and_then(|location| location.file.as_ref()),
        result
            .source_location
            .as_ref()
            .and_then(|location| location.line),
        result
            .source_location
            .as_ref()
            .and_then(|location| location.column),
    ) {
        writeln!(out, "  source: {file}:{line}:{column}")?;
    }
    Ok(())
}

fn origin_text(origin: &OriginFact) -> String {
    match origin {
        OriginFact::Source {
            name, line, column, ..
        } => format!(
            "{name}{}",
            line.map_or_else(String::new, |line| {
                format!(" @{}:{}", line, column.unwrap_or(1))
            })
        ),
        OriginFact::StringLiteral { text } => format!("{text:?}"),
        OriginFact::Constant { value } => format!("const {value}"),
        OriginFact::LocalBuffer {
            name,
            size,
            frame_offset,
        } => format!(
            "local {name}{}{}",
            size.map_or_else(String::new, |size| format!("[{size}]")),
            frame_offset.map_or_else(String::new, |offset| format!("{offset:+}"))
        ),
        OriginFact::Parameter { index, name, .. } => format!(
            "param{}{}",
            index,
            name.as_deref()
                .map_or_else(String::new, |name| format!(" {name}"))
        ),
        OriginFact::CallReturn { callee, .. } => format!(
            "ret of {}",
            callee.clone().unwrap_or_else(|| "?".to_string())
        ),
        OriginFact::Global { address, name } => format!(
            "global {}{}",
            address.clone().unwrap_or_default(),
            name.as_deref()
                .map_or_else(String::new, |name| format!(" ({name})"))
        ),
        OriginFact::Memory { base } => format!("*({})", origin_text(base)),
        OriginFact::Unknown { reason } => format!("unknown({reason})"),
        OriginFact::NonLiteral { reason } => format!("non-literal({reason})"),
        OriginFact::Adjusted { base } => format!("{}+?", origin_text(base)),
    }
}
