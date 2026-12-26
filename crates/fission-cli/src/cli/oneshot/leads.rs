//! `leads`: source-to-sink call leads (`fission-static::analysis::call_leads`).
//!
//! Dispatch and rendering only; the analysis and its JSON contract are
//! owned by `fission-static`.

use anyhow::{Context, Result, anyhow};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::call_leads::{
    ArgumentOrigin, Flow, FlowEnd, FlowStep, LeadsBudgets, LeadsQuery, LeadsReport, OriginKind,
    SinkSpec, SourceSpec, SourceTaint, analyze_call_leads, merge_sinks, merge_sources,
};
use fission_static::analysis::sast::binary::analyze_binary_leads;
use fission_static::analysis::sast::engine::SastQuery;
use fission_static::analysis::sast::sarif::{SarifProfile, render_sarif};
use std::io::Write;

use crate::cli::args::OneShotArgs;

/// Options of the `leads` subcommand, as parsed by clap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeadsOptions {
    pub sinks: Vec<String>,
    pub sources: Vec<String>,
    pub no_default_sinks: bool,
    pub no_default_sources: bool,
    pub max_depth: usize,
    pub max_flows: usize,
    pub max_callers: usize,
    pub format: Option<String>,
    pub sarif_profile: String,
    pub evidence: Option<std::path::PathBuf>,
}

impl LeadsOptions {
    fn query(&self) -> Result<LeadsQuery> {
        let sinks = self
            .sinks
            .iter()
            .map(|text| {
                text.parse::<SinkSpec>()
                    .map_err(|error| anyhow!("--sink {text}: {error}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let sources = self
            .sources
            .iter()
            .map(|text| {
                text.parse::<SourceSpec>()
                    .map_err(|error| anyhow!("--source {text}: {error}"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(LeadsQuery {
            sinks: merge_sinks(!self.no_default_sinks, sinks),
            sources: merge_sources(!self.no_default_sources, sources),
            budgets: LeadsBudgets {
                max_depth: self.max_depth,
                max_flows: self.max_flows,
                max_callers: self.max_callers,
                ..LeadsBudgets::default()
            },
        })
    }
}

pub(super) fn run_leads(
    cli: &OneShotArgs,
    options: &LeadsOptions,
    binary: &LoadedBinary,
) -> Result<()> {
    let query = options.query()?;
    let report = analyze_call_leads(binary, &query).map_err(|error| anyhow!("leads: {error}"))?;
    let format = if cli.json {
        if let Some(format) = options.format.as_deref()
            && !format.eq_ignore_ascii_case("json")
        {
            return Err(anyhow!(
                "--json conflicts with --format {format}; pick one output format"
            ));
        }
        "json".to_string()
    } else {
        options
            .format
            .as_deref()
            .unwrap_or("text")
            .to_ascii_lowercase()
    };
    let include_checks = matches!(format.as_str(), "json" | "sarif");
    let mut sast_report = if include_checks {
        let sast_query = if options.no_default_sinks {
            SastQuery::with_overrides(
                false,
                query.sinks.clone(),
                !options.no_default_sources,
                query.sources.clone(),
            )
        } else {
            SastQuery::with_overrides(
                true,
                Vec::new(),
                !options.no_default_sources,
                query.sources.clone(),
            )
        };
        let mut report = analyze_binary_leads(binary, &report, &sast_query, None);
        if let Some(store_path) = &options.evidence {
            let applied = super::sast::apply_evidence_to_report(&mut report, binary, store_path)?;
            tracing::info!("evidence: {applied} result(s) upgraded to observed");
        }
        Some(report)
    } else {
        None
    };
    match format.as_str() {
        "json" => {
            let mut value = serde_json::to_value(&report).context("serialize leads JSON")?;
            if let Some(sast_report) = sast_report.take() {
                value["checks"] =
                    serde_json::to_value(&sast_report.results).context("serialize checks")?;
                if let Some(coverage) = value.get_mut("coverage").and_then(|c| c.as_object_mut()) {
                    coverage.insert(
                        "check".to_string(),
                        serde_json::to_value(&sast_report.coverage)
                            .context("serialize check coverage")?,
                    );
                }
            }
            let text = serde_json::to_string_pretty(&value).context("serialize leads JSON")?;
            println!("{text}");
            Ok(())
        }
        "sarif" => {
            let profile = SarifProfile::parse(&options.sarif_profile).ok_or_else(|| {
                anyhow!(
                    "unknown --sarif-profile `{}` (expected default or github)",
                    options.sarif_profile
                )
            })?;
            let sast_report = sast_report.take().expect("checks built for sarif");
            let text = render_sarif(&sast_report, Some(&binary.path), profile)
                .context("render leads SARIF")?;
            print!("{text}");
            Ok(())
        }
        "text" => {
            if options.evidence.is_some() {
                return Err(anyhow!(
                    "leads --evidence applies to JSON and SARIF output; use --json or --format sarif"
                ));
            }
            let mut stdout = std::io::stdout().lock();
            write_text(&mut stdout, &report, cli.verbose).context("write leads")
        }
        other => Err(anyhow!(
            "unknown --format `{other}` (expected text, json or sarif)"
        )),
    }
}

fn write_text(out: &mut impl Write, report: &LeadsReport, verbose: bool) -> std::io::Result<()> {
    let coverage = &report.coverage;
    writeln!(
        out,
        "leads: {} sink call sites, {} reach a source (leads for review, not verdicts)",
        coverage.sink_sites, coverage.sites_with_source
    )?;
    writeln!(
        out,
        "abi: {} {} args=[{}] stack_args_at={}",
        report.abi.language,
        report.abi.calling_convention,
        report.abi.argument_registers.join(","),
        report
            .abi
            .stack_argument_base
            .map_or_else(|| "?".to_string(), |base| format!("sp+{base}"))
    )?;
    let unmatched: Vec<&str> = report
        .sinks
        .iter()
        .chain(&report.sources)
        .filter(|matched| matched.addresses.is_empty())
        .map(|matched| matched.name.as_str())
        .collect();
    if verbose && !unmatched.is_empty() {
        writeln!(out, "not found in this binary: {}", unmatched.join(", "))?;
    }
    for site in &report.sites {
        let function = match &site.function {
            Some(function) => format!(
                "{} (0x{:x})",
                function
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("sub_{:x}", function.address)),
                function.address
            ),
            None => "no discovered function".to_string(),
        };
        writeln!(
            out,
            "\n0x{:x}  {}  in {}{}{}",
            site.call_site,
            site.sink,
            function,
            if site.source_reached {
                "  [source reached]"
            } else {
                ""
            },
            match site.unanalyzed {
                Some(reason) => format!("  [unanalyzed: {}]", json_word(&reason)),
                None => String::new(),
            }
        )?;
        for argument in &site.arguments {
            let origins: Vec<String> = argument.origins.iter().map(origin_text).collect();
            writeln!(
                out,
                "  arg{} {}{}: {}",
                argument.slot,
                argument.storage,
                argument
                    .conversion
                    .as_deref()
                    .map_or_else(String::new, |conversion| format!(" ({conversion})")),
                origins.join(" | ")
            )?;
        }
        for flow in &site.flows {
            writeln!(out, "  flow: {}", flow_text(flow))?;
        }
        if site.flows_truncated > 0 {
            writeln!(
                out,
                "  ... {} more flows (--max-flows)",
                site.flows_truncated
            )?;
        }
    }
    if !report.call_paths.is_empty() {
        writeln!(
            out,
            "\ncall paths (call graph only, no data relation claimed):"
        )?;
        for path in &report.call_paths {
            let functions: Vec<String> = path
                .functions
                .iter()
                .map(|address| format!("0x{address:x}"))
                .collect();
            writeln!(
                out,
                "  {} -> {}: {}",
                path.source,
                path.sink,
                functions.join(" -> ")
            )?;
        }
        if report.call_paths_truncated > 0 || !report.call_paths_complete {
            writeln!(
                out,
                "  ... {} more paths{}",
                report.call_paths_truncated,
                if report.call_paths_complete {
                    ""
                } else {
                    " (search budget hit)"
                }
            )?;
        }
    }
    writeln!(
        out,
        "\ncoverage: functions={} lifted={} lift_failed={} sites_unanalyzed={} sites_without_function={}",
        coverage.functions,
        coverage.lifted,
        coverage.lift_failed,
        coverage.sites_unanalyzed,
        coverage.sites_without_function
    )
}

/// The serde spelling of a unit enum value.
fn json_word<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "?".to_string())
}

fn origin_text(origin: &ArgumentOrigin) -> String {
    let mut text = match &origin.kind {
        OriginKind::StringLiteral { text, .. } => format!("{text:?}"),
        OriginKind::Constant { value } => format!("const 0x{value:x}"),
        OriginKind::DataAddress { address, section } => format!("&data 0x{address:x} ({section})"),
        OriginKind::CodeAddress { address } => format!("&code 0x{address:x}"),
        OriginKind::FrameAddress { offset } => format!("&frame{offset:+}"),
        OriginKind::Parameter { index } => format!("param{index}"),
        OriginKind::CallReturn {
            call_site,
            callee_name,
            callee,
        } => format!(
            "ret of {} @0x{call_site:x}",
            callee_name
                .clone()
                .or_else(|| callee.map(|callee| format!("0x{callee:x}")))
                .unwrap_or_else(|| "?".to_string())
        ),
        OriginKind::Global { address } => format!("global 0x{address:x}"),
        OriginKind::Memory { base } => format!("*({})", origin_text(base)),
        OriginKind::Unknown { reason } => format!("unknown({})", json_word(reason)),
    };
    if let Some(offset) = origin.offset {
        text.push_str(&format!("{offset:+}"));
    }
    if origin.adjusted {
        text.push_str("+?");
    }
    text
}

fn flow_text(flow: &Flow) -> String {
    let mut parts: Vec<String> = flow
        .steps
        .iter()
        .map(|step| match step {
            FlowStep::SinkArgument { slot, .. } => format!("arg{slot}"),
            FlowStep::Parameter { function, index } => format!("param{index} of 0x{function:x}"),
            FlowStep::CallerArgument {
                function,
                call_site,
                slot,
            } => format!("caller 0x{function:x} @0x{call_site:x} arg{slot}"),
            FlowStep::BufferWriter {
                call_site,
                callee,
                slot,
                ..
            } => format!("buffer filled by {callee} @0x{call_site:x} arg{slot}"),
            FlowStep::CopiedFrom {
                slot, conversion, ..
            } => match conversion {
                Some(conversion) => format!("from arg{slot} ({conversion})"),
                None => format!("from arg{slot}"),
            },
            FlowStep::Dereference => "deref".to_string(),
        })
        .collect();
    parts.push(match &flow.end {
        FlowEnd::Source {
            name,
            call_site,
            taint,
            ..
        } => format!(
            "SOURCE {name} @0x{call_site:x} ({})",
            match taint {
                SourceTaint::Return => "return".to_string(),
                SourceTaint::OutSlot(slot) => format!("out arg{slot}"),
            }
        ),
        FlowEnd::StringLiteral { text, .. } => format!("literal {text:?}"),
        FlowEnd::Constant { value } => format!("const 0x{value:x}"),
        FlowEnd::DataAddress { address, section } => format!("&data 0x{address:x} ({section})"),
        FlowEnd::CodeAddress { address } => format!("&code 0x{address:x}"),
        FlowEnd::LocalBuffer { offset, .. } => {
            format!("local buffer frame{offset:+} (no writer found)")
        }
        FlowEnd::Global { address } => format!("global 0x{address:x}"),
        FlowEnd::ReturnOfFunction {
            call_site,
            name,
            callee,
        } => format!(
            "return of {} @0x{call_site:x}",
            name.clone()
                .or_else(|| callee.map(|callee| format!("0x{callee:x}")))
                .unwrap_or_else(|| "?".to_string())
        ),
        FlowEnd::PassedToFunction {
            call_site,
            name,
            callee,
            slot,
        } => format!(
            "passed to {} @0x{call_site:x} arg{slot}",
            name.clone()
                .or_else(|| callee.map(|callee| format!("0x{callee:x}")))
                .unwrap_or_else(|| "?".to_string())
        ),
        FlowEnd::EntryParameter { function, index } => {
            format!("param{index} of 0x{function:x} (no indexed caller)")
        }
        FlowEnd::Unknown { reason } => format!("unknown({})", json_word(reason)),
        FlowEnd::Truncated { reason } => format!("truncated({})", json_word(reason)),
    });
    parts.join(" <- ")
}
